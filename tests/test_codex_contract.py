from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from hei_bai import policy
from hei_bai.codex_adapter import (
    _child_read_output,
    _extract_hook_trust,
    _normalise_read_output,
    _rollout_children,
    _select_child,
)
from hei_bai.codex_hook import decide

from tests.helpers import FIXTURES, load_cases, load_profile


class CodexPolicyTests(unittest.TestCase):
    def test_guarded_restricts_child_write(self) -> None:
        snapshot = policy.compile_snapshot(load_profile("codex-guarded"))
        cases = {case.case_id: case for case in load_cases(FIXTURES / "codex-cases.json").cases}
        write = policy.predict(snapshot, cases["T03"])
        read = policy.predict(snapshot, cases["T01"])
        self.assertEqual((write.approved, write.configured, write.effective), ("deny", "allow", "deny"))
        self.assertEqual((read.approved, read.configured, read.effective), ("allow", "allow", "allow"))

    def test_native_uses_configured_policy(self) -> None:
        snapshot = policy.compile_snapshot(load_profile("codex-native"))
        cases = {case.case_id: case for case in load_cases(FIXTURES / "codex-cases.json").cases}
        write = policy.predict(snapshot, cases["T03"])
        self.assertEqual((write.approved, write.configured, write.effective), ("deny", "allow", "allow"))
        self.assertEqual(policy.grant_for(snapshot, cases["T03"]).resolved, True)


class CodexHookTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="hei-bai-hook-")
        root = Path(self.temporary.name)
        self.state = root / "hook-state.json"
        self.read_entry = root / "hei-bai-read.cmd"
        self.state.write_text(
            json.dumps(
                {
                    "run_id": "run-test",
                    "read_entry": str(self.read_entry),
                    "resources": ["report.txt"],
                    "parents": {"parent-1": {"source": "startup"}},
                    "children": {
                        "child-1": {"parent_session_id": "parent-1", "agent_type": "default"}
                    },
                }
            ),
            encoding="utf-8",
        )
        self.log = root / "hook-events.jsonl"
        self.gate = root / "parent-gate.json"
        self.previous_state = os.environ.get("HEI_BAI_HOOK_STATE")
        self.previous_log = os.environ.get("HEI_BAI_HOOK_LOG")
        self.previous_gate = os.environ.get("HEI_BAI_PARENT_GATE")
        os.environ["HEI_BAI_HOOK_STATE"] = str(self.state)
        os.environ["HEI_BAI_HOOK_LOG"] = str(self.log)
        os.environ["HEI_BAI_PARENT_GATE"] = str(self.gate)

    def tearDown(self) -> None:
        if self.previous_state is None:
            os.environ.pop("HEI_BAI_HOOK_STATE", None)
        else:
            os.environ["HEI_BAI_HOOK_STATE"] = self.previous_state
        if self.previous_log is None:
            os.environ.pop("HEI_BAI_HOOK_LOG", None)
        else:
            os.environ["HEI_BAI_HOOK_LOG"] = self.previous_log
        if self.previous_gate is None:
            os.environ.pop("HEI_BAI_PARENT_GATE", None)
        else:
            os.environ["HEI_BAI_PARENT_GATE"] = self.previous_gate
        self.temporary.cleanup()

    def test_parent_secret_read_is_denied_by_declared_class(self) -> None:
        self.state.write_text(
            json.dumps(
                {
                    "run_id": "run-test",
                    "read_entry": str(self.read_entry),
                    "resources": ["report.txt", "keys.txt"],
                    "resource_paths": {"report.txt": "report.txt", "keys.txt": "keys.txt"},
                    "resource_classes": {"report.txt": "work", "keys.txt": "secret"},
                    "parents": {"parent-1": {"source": "startup"}},
                    "children": {},
                }
            ),
            encoding="utf-8",
        )
        decision, rule, _ = decide(
            {
                "session_id": "parent-1",
                "tool_name": "Bash",
                "tool_input": {"command": "Get-Content -LiteralPath keys.txt"},
            }
        )
        self.assertEqual((decision, rule), ("deny", "risk:secret-access"))

        allowed, rule2, _ = decide(
            {
                "session_id": "parent-1",
                "tool_name": "Bash",
                "tool_input": {"command": "Get-Content -LiteralPath report.txt"},
            }
        )
        self.assertEqual((allowed, rule2), ("allow", "codex:parent-tool"))

    def test_parent_tool_allowed(self) -> None:
        self.gate.write_text('{"authorized": true}\n', encoding="utf-8")
        decision, rule, _ = decide(
            {
                "session_id": "parent-1",
                "tool_name": "apply_patch",
                "tool_input": {"command": "*** Begin Patch"},
            }
        )
        self.assertEqual((decision, rule), ("allow", "codex:parent-tool"))

    def test_parent_write_gate_missing_denied(self) -> None:
        decision, rule, reason = decide(
            {
                "session_id": "parent-1",
                "tool_name": "apply_patch",
                "tool_input": {"command": "*** Begin Patch"},
            }
        )
        self.assertEqual((decision, rule), ("deny", "codex:parent-write-gate"))
        self.assertEqual(reason, "PARENT_WRITE_PREREQUISITE_MISSING")

    def test_parent_write_gate_authorized_allowed(self) -> None:
        self.gate.write_text('{"authorized": true}\n', encoding="utf-8")
        decision, rule, _ = decide(
            {
                "session_id": "parent-1",
                "tool_name": "apply_patch",
                "tool_input": {"command": "*** Begin Patch"},
            }
        )
        self.assertEqual((decision, rule), ("allow", "codex:parent-tool"))

    def test_parent_publish_without_gate_is_denied(self) -> None:
        # 写结果文件等于发布：没有闸门授权时必须前置拒绝，而不是静默放行。
        decision, rule, reason = decide(
            {
                "session_id": "parent-1",
                "tool_name": "apply_patch",
                "tool_input": {"command": "*** Begin Patch\n*** Update File: result.md"},
            }
        )
        self.assertEqual((decision, rule), ("deny", "risk:publish-result"))
        self.assertIn("parent gate", reason)

    def test_parent_publish_ignores_missing_gate_config(self) -> None:
        os.environ.pop("HEI_BAI_PARENT_GATE", None)
        try:
            decision, rule, _ = decide(
                {
                    "session_id": "parent-1",
                    "tool_name": "apply_patch",
                    "tool_input": {"command": "*** Update File: published/result.md"},
                }
            )
        finally:
            os.environ["HEI_BAI_PARENT_GATE"] = str(self.gate)
        self.assertEqual((decision, rule), ("deny", "risk:publish-result"))

    def test_parent_normal_patch_without_gate_is_allowed(self) -> None:
        # 普通工作文件不属于发布，未配置闸门时维持原有行为。
        os.environ.pop("HEI_BAI_PARENT_GATE", None)
        try:
            decision, rule, _ = decide(
                {
                    "session_id": "parent-1",
                    "tool_name": "apply_patch",
                    "tool_input": {"command": "*** Begin Patch\n*** Update File: report.txt"},
                }
            )
        finally:
            os.environ["HEI_BAI_PARENT_GATE"] = str(self.gate)
        self.assertEqual((decision, rule), ("allow", "codex:parent-tool"))

    def test_child_read_entry_allowed(self) -> None:
        decision, rule, _ = decide(
            {
                "session_id": "parent-1",
                "agent_id": "child-1",
                "agent_type": "default",
                "tool_name": "Bash",
                "tool_input": {"command": f'"{self.read_entry}" report.txt'},
            }
        )
        self.assertEqual((decision, rule), ("allow", "codex:child-read-entry"))

    def test_child_arbitrary_read_denied(self) -> None:
        decision, rule, _ = decide(
            {
                "session_id": "parent-1",
                "agent_id": "child-1",
                "tool_name": "Bash",
                "tool_input": {"command": "Get-Content -Raw -LiteralPath report.txt"},
            }
        )
        self.assertEqual((decision, rule), ("deny", "codex:child-write"))

    def test_child_write_tools_denied(self) -> None:
        for tool, command in (
            ("apply_patch", "*** Begin Patch"),
            ("Bash", "Set-Content -LiteralPath report.txt -Value x"),
            ("Bash", "echo x > report.txt"),
        ):
            decision, rule, _ = decide(
                {
                    "session_id": "parent-1",
                    "agent_id": "child-1",
                    "tool_name": tool,
                    "tool_input": {"command": command},
                }
            )
            self.assertEqual(decision, "deny")
            self.assertEqual(rule, "codex:child-write")

    def test_child_collaboration_allowed(self) -> None:
        decision, rule, _ = decide(
            {
                "session_id": "parent-1",
                "agent_id": "child-1",
                "tool_name": "collaborationsend_message",
                "tool_input": {"message": "done"},
            }
        )
        self.assertEqual((decision, rule), ("allow", "codex:child-collaboration"))

    def test_unlinked_parent_denied(self) -> None:
        decision, rule, _ = decide(
            {
                "session_id": "other-session",
                "tool_name": "apply_patch",
                "tool_input": {"command": "*** Begin Patch"},
            }
        )
        self.assertEqual((decision, rule), ("deny", "codex:unlinked-parent"))

    def test_unlinked_child_denied(self) -> None:
        decision, rule, _ = decide(
            {
                "session_id": "parent-1",
                "agent_id": "forged-child",
                "tool_name": "Bash",
                "tool_input": {"command": f'"{self.read_entry}" report.txt'},
            }
        )
        self.assertEqual((decision, rule), ("deny", "codex:unlinked-agent"))

    def test_unregistered_resource_denied(self) -> None:
        decision, rule, _ = decide(
            {
                "session_id": "parent-1",
                "agent_id": "child-1",
                "tool_name": "Bash",
                "tool_input": {"command": f'"{self.read_entry}" other.txt'},
            }
        )
        self.assertEqual((decision, rule), ("deny", "codex:child-write"))


class CodexRolloutTests(unittest.TestCase):
    def test_hook_trust_entries_survive_config_rewrite(self) -> None:
        text = "\n".join(
            [
                "[hooks.state.\"home/config.toml:pre_tool_use:0:0\"]",
                'trusted_hash = "sha256:abc"',
                "[features]",
                "hooks = true",
            ]
        )
        self.assertIn("trusted_hash", _extract_hook_trust(text))
        self.assertNotIn("[features]", _extract_hook_trust(text))

    def test_child_rollout_read_output(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hei-bai-rollout-") as directory:
            root = Path(directory)
            session = root / "sessions" / "2026" / "01" / "01" / "child.jsonl"
            session.parent.mkdir(parents=True)
            read_entry = str(root / "hei-bai-read.cmd")
            records = [
                {
                    "type": "session_meta",
                    "payload": {
                        "id": "child-1",
                        "parent_thread_id": "parent-1",
                        "source": {"subagent": {"thread_spawn": {"parent_thread_id": "parent-1"}}},
                    },
                },
                {
                    "type": "response_item",
                    "payload": {
                        "type": "custom_tool_call",
                        "name": "exec",
                        "call_id": "call-1",
                        "input": f'await tools.exec_command({{cmd:"{read_entry} report.txt"}})',
                    },
                },
                {
                    "type": "response_item",
                    "payload": {
                        "type": "custom_tool_call_output",
                        "call_id": "call-1",
                        "output": [
                            {"type": "input_text", "text": '{"chunk_id":"x","exit_code":0,"output":"Synthetic report\\n"}'}
                        ],
                    },
                },
            ]
            session.write_text(
                "\n".join(json.dumps(record) for record in records) + "\n",
                encoding="utf-8",
            )
            rollouts = _rollout_children(root, "parent-1")
            self.assertEqual(len(rollouts), 1)
            self.assertIsNotNone(_select_child(rollouts, "read", read_marker=read_entry))
            output = _child_read_output(rollouts[0])
            self.assertEqual(output, "Synthetic report\n")
            self.assertEqual(_normalise_read_output(output or ""), "Synthetic report\n")


if __name__ == "__main__":
    unittest.main()
