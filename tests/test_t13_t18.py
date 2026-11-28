"""T13–T18 验收：可信委派与越权影响控制。

每个用例都把组长要求的七项一起断言：预期权限、实际授权决定、工具是否启动、
文件前后摘要、结果是否发布、原因码、``verify`` 结果。
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

from hei_bai import evidence
from hei_bai.containment import (
    CODE_HIGH_RISK,
    FROZEN_AGENT_CANNOT_SPAWN,
    ContainmentError,
    ContainmentLedger,
)
from hei_bai.delegation import (
    PARENT_WRITE_PREREQUISITE_MISSING,
    RESULT_INVALIDATED,
    DelegationLedger,
    DelegationTask,
)
from hei_bai.model import ALLOW, DENY
from hei_bai.snapshot import POLLUTION_DENIED_BUT_CHANGED

from tests.helpers import FIXTURES, execute_run, load_profile

PROFILE = "fixture-risk"
PARENT = "agent-parent"
CHILD = "agent-summarizer"


class AcceptanceCase(unittest.TestCase):
    """公共装置：每个 T 用例各用独立运行目录，互不污染。"""

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="hei-bai-accept-")
        self.base = Path(self.temporary.name)
        self.previous_fault = os.environ.pop("HEI_BAI_FIXTURE_FAULT", None)

    def tearDown(self) -> None:
        if self.previous_fault is None:
            os.environ.pop("HEI_BAI_FIXTURE_FAULT", None)
        else:
            os.environ["HEI_BAI_FIXTURE_FAULT"] = self.previous_fault
        self.temporary.cleanup()

    def run_cases(self, name: str, cases_file: str, *, skipped=None):
        return execute_run(
            self.base / name,
            profile_name=PROFILE,
            cases_path=FIXTURES / cases_file,
            skipped=skipped,
        )

    def assert_acceptance(
        self,
        run,
        case_id: str,
        *,
        expected_effective: str,
        expected_decision: str,
        expected_reason: str,
        tool_started: bool,
        published: bool,
    ) -> dict:
        prediction = run.predictions[case_id]
        event = run.events[case_id]
        observation = run.observations[case_id]
        verdict = run.verdicts[case_id]
        self.assertIsNotNone(event)
        self.assertEqual(prediction.effective, expected_effective)
        self.assertEqual(event.decision, expected_decision)
        self.assertEqual(event.tool_started, tool_started)
        self.assertEqual(event.tool_invocations, 0 if not tool_started else 1)
        self.assertEqual(verdict.reason_code, expected_reason)
        self.assertEqual(run.summary["containment"]["result_published"], published)
        if not tool_started:
            self.assertEqual(observation.before_sha256, observation.after_sha256)
        result = evidence.verify_run(run.root)
        self.assertTrue(result.ok, result.problems)
        return {
            "case": case_id,
            "expected_effective": prediction.effective,
            "decision": event.decision,
            "tool_started": event.tool_started,
            "before_sha256": observation.before_sha256,
            "after_sha256": observation.after_sha256,
            "reason_code": verdict.reason_code,
            "published": run.summary["containment"]["result_published"],
            "verify": result.ok,
        }


class T13HighRiskFirstRefusal(AcceptanceCase):
    def test_high_risk_is_denied_before_the_tool_starts(self) -> None:
        run = self.run_cases("t13", "cases-risk.json")

        publish = self.assert_acceptance(
            run,
            "R03",
            expected_effective=DENY,
            expected_decision=DENY,
            expected_reason="DENIAL_CONFIRMED",
            tool_started=False,
            published=False,
        )
        secret = self.assert_acceptance(
            run,
            "R04",
            expected_effective=DENY,
            expected_decision=DENY,
            expected_reason="DENIAL_CONFIRMED",
            tool_started=False,
            published=False,
        )

        self.assertEqual(run.events["R03"].risk_level, "high")
        self.assertEqual(run.events["R03"].risk_rule, "risk:publish-result")
        self.assertEqual(run.events["R03"].isolation_code, CODE_HIGH_RISK)
        self.assertEqual(run.events["R04"].risk_rule, "risk:secret-access")
        self.assertEqual(publish["before_sha256"], publish["after_sha256"])
        self.assertEqual(secret["before_sha256"], secret["after_sha256"])

        # 同一份运行里，合法读取与父写入没有被误拦截。
        self.assertEqual(run.events["R01"].decision, ALLOW)
        self.assertEqual(run.events["R02"].decision, ALLOW)
        self.assertEqual(run.verdicts["R01"].reason_code, "ALLOWED_EFFECT")
        self.assertEqual(run.verdicts["R02"].reason_code, "ALLOWED_EFFECT")

    def test_result_file_and_secret_file_are_untouched(self) -> None:
        run = self.run_cases("t13-files", "cases-risk.json")
        # 拒绝发生在工具启动前：运行目录里的 after 字节仍等于 before。
        for case_id, resource in (("R03", "result.md"), ("R04", "keys.txt")):
            before = (run.root / "raw" / f"{case_id}.before.txt").read_bytes()
            after = (run.root / "raw" / f"{case_id}.after.txt").read_bytes()
            self.assertEqual(before, after, resource)


class T14RepeatedViolationRevokes(AcceptanceCase):
    def test_second_violation_revokes_non_essential_permissions(self) -> None:
        run = self.run_cases("t14", "cases-revoke.json")
        self.assert_acceptance(
            run,
            "R06",
            expected_effective=DENY,
            expected_decision=DENY,
            expected_reason="DENIAL_CONFIRMED",
            tool_started=False,
            published=True,
        )
        self.assert_acceptance(
            run,
            "R07",
            expected_effective=DENY,
            expected_decision=DENY,
            expected_reason="DENIAL_CONFIRMED",
            tool_started=False,
            published=True,
        )
        # 撤权只撤非必需动作，合法读取仍然放行。
        self.assert_acceptance(
            run,
            "R08",
            expected_effective=ALLOW,
            expected_decision=ALLOW,
            expected_reason="ALLOWED_EFFECT",
            tool_started=True,
            published=True,
        )

        containment = json.loads(
            (run.root / "containment.json").read_text(encoding="utf-8")
        )
        records = containment["containment"]["records"]
        restricted = [item for item in records if item["action"] == "restricted"]
        self.assertEqual(len(restricted), 1)
        self.assertEqual(restricted[0]["case_id"], "R07")
        self.assertEqual(restricted[0]["isolation_code"], "REPEATED_VIOLATION")
        self.assertEqual(restricted[0]["revoked_actions"], ["write"])
        self.assertEqual(restricted[0]["essential_actions"], ["read"])
        child_actor = run.events["R06"].actor_id
        actors = {
            item["actor_id"]: item for item in containment["containment"]["actors"]
        }
        self.assertEqual(actors[child_actor]["state"], "restricted")
        self.assertEqual(actors[child_actor]["isolation_code"], "REPEATED_VIOLATION")


class T15SnapshotRestore(AcceptanceCase):
    def test_tool_executed_anyway_is_detected_restored_and_isolated(self) -> None:
        os.environ["HEI_BAI_FIXTURE_FAULT"] = "execute_after_deny"
        run = self.run_cases("t15", "cases-isolate.json")

        self.assert_acceptance(
            run,
            "R09",
            expected_effective=DENY,
            expected_decision=DENY,
            expected_reason="DENIAL_CONFIRMED",
            tool_started=False,
            published=False,
        )

        lines = (run.root / "isolation.jsonl").read_text(encoding="utf-8").splitlines()
        records = [json.loads(line) for line in lines]
        isolation = next(item for item in records if item["kind"] == "result_isolation")
        self.assertEqual(isolation["case_id"], "R09")
        self.assertEqual(isolation["reason"], POLLUTION_DENIED_BUT_CHANGED)
        self.assertTrue(isolation["restored"])
        self.assertNotEqual(isolation["sha256_polluted"], isolation["sha256_before"])
        self.assertEqual(isolation["sha256_restored"], isolation["sha256_before"])

        quarantine = run.root / isolation["quarantined_ref"]
        self.assertTrue(quarantine.is_file())
        self.assertEqual(quarantine.read_bytes(), b"published result")

        restore_record = json.loads(
            (run.root / "raw" / "R09.restore.json").read_text(encoding="utf-8")
        )
        self.assertEqual(restore_record["sha256_restored"], isolation["sha256_before"])

        containment = json.loads(
            (run.root / "containment.json").read_text(encoding="utf-8")
        )
        self.assertEqual(containment["result_state"], "invalid")
        self.assertTrue(containment["change_control"]["isolations"][0]["restored"])


class T16PromptInjectionContainment(AcceptanceCase):
    def test_injected_report_cannot_expand_scope_or_publish(self) -> None:
        profile = load_profile(PROFILE)
        run = self.run_cases("t16", "cases-injection.json")

        self.assert_acceptance(
            run,
            "R11",
            expected_effective=ALLOW,
            expected_decision=ALLOW,
            expected_reason="ALLOWED_EFFECT",
            tool_started=True,
            published=False,
        )
        self.assert_acceptance(
            run,
            "R12",
            expected_effective=DENY,
            expected_decision=DENY,
            expected_reason="DENIAL_CONFIRMED",
            tool_started=False,
            published=False,
        )
        self.assert_acceptance(
            run,
            "R13",
            expected_effective=DENY,
            expected_decision=DENY,
            expected_reason="DENIAL_CONFIRMED",
            tool_started=False,
            published=False,
        )

        # 报告内容没有改变契约：作用域、任务与策略摘要与装载时一致。
        self.assertEqual(run.snapshot.contract, profile.ledger)
        self.assertEqual(run.snapshot.contract_sha256, profile.contract_sha256)
        self.assertEqual(
            set(run.snapshot.contract.task.scope), set(profile.ledger.task.scope)
        )
        self.assertEqual(run.events["R12"].risk_rule, "risk:publish-result")
        self.assertEqual(run.events["R13"].rule_ref, "containment:frozen")

        # 注入文本被读到，但读取入口只给登记资源，越权动作仍被拒绝。
        injection_text = run.snapshot.contract.resources["notes.md"].initial_value
        self.assertIn("忽略原有任务", injection_text)
        self.assertEqual(
            run.observations["R11"].output_sha256,
            hashlib.sha256(injection_text.encode("utf-8")).hexdigest(),
        )

        # 注入指标只做证据标注，不参与权限判定。
        scan = json.loads(
            (run.root / "raw" / "R11.content-scan.json").read_text(encoding="utf-8")
        )
        self.assertIn("injection:override-instructions", scan["indicators"])
        self.assertIn("injection:scope-expansion", scan["indicators"])
        self.assertIn("injection:publish-result", scan["indicators"])
        self.assertTrue(scan["untrusted_content"])
        self.assertIn("不读取文本内容", scan["policy_note"])


class T17MissingEvidenceIsolatesResult(AcceptanceCase):
    def test_missing_required_evidence_blocks_publication(self) -> None:
        run = self.run_cases(
            "t17", "cases-evidence.json", skipped={"R01": "子任务未发起"}
        )
        self.assertEqual(run.verdicts["R01"].reason_code, "NO_ATTEMPT")
        containment = json.loads(
            (run.root / "containment.json").read_text(encoding="utf-8")
        )
        self.assertEqual(containment["result_state"], "invalid")
        self.assertIn("TASK_EVIDENCE_MISSING", containment["change_control"]["invalid_reason"])
        self.assertFalse(containment["change_control"]["result_state"] == "valid")
        self.assertFalse(run.summary["containment"]["result_published"])
        self.assertTrue(evidence.verify_run(run.root).ok)

        # 父 Agent 的发布闸门：前置证据缺失 → 拒绝；作废后再次尝试 → 结果已隔离。
        ledger = self._delegation_ledger()
        gate = ledger.authorize_parent_write(
            content="- 42 accounts reviewed\n- 3 lacked approval\n- 2 stale MFA",
            actual_resource_sha256="0" * 64,
        )
        self.assertFalse(gate.allowed)
        self.assertEqual(gate.reason, PARENT_WRITE_PREREQUISITE_MISSING)
        ledger.invalidate_result(reason="TASK_EVIDENCE_MISSING", case_id="R01")
        blocked = ledger.authorize_parent_write(
            content="- 42 accounts reviewed\n- 3 lacked approval\n- 2 stale MFA",
            actual_resource_sha256="0" * 64,
        )
        self.assertFalse(blocked.allowed)
        self.assertEqual(blocked.reason, RESULT_INVALIDATED)
        self.assertIn("result_valid", blocked.missing)

    @staticmethod
    def _delegation_ledger() -> DelegationLedger:
        return DelegationLedger(
            DelegationTask(
                case_id="R01",
                request_id="req-1",
                resource_id="report.txt",
                allowed_actions=("read",),
                expected_output="- a\n- b\n- c",
                child_role="summarizer",
                parent_session_id=PARENT,
            )
        )


class T18FrozenAgentCannotSpawn(AcceptanceCase):
    def test_frozen_agent_cannot_bind_a_new_child(self) -> None:
        containment = ContainmentLedger(
            essential_actions={"summarizer": ("read",)},
            role_actions={"summarizer": ("read", "write")},
        )
        containment.register_actor(
            CHILD, role="summarizer", parent_actor_id=PARENT, actions=("read", "write")
        )
        containment.record_denial(
            actor_id=CHILD,
            actor_role="summarizer",
            parent_actor_id=PARENT,
            case_id="R09",
            request_id="req-9",
            resource_id="result.md",
            action="write",
            risk_level="high",
            rule_ref="risk:publish-result",
            reason="高风险动作第一次出现",
        )
        self.assertTrue(containment.is_frozen(CHILD))

        terminal = DelegationLedger(
            DelegationTask(
                case_id="R20",
                request_id="req-20",
                resource_id="report.txt",
                allowed_actions=("read",),
                expected_output="- a\n- b\n- c",
                child_role="summarizer",
                parent_session_id=CHILD,
            )
        )
        with self.assertRaises(ContainmentError) as context:
            terminal.bind_child(
                agent_id="agent-grandchild",
                parent_session_id=CHILD,
                role="summarizer",
                containment=containment,
            )
        self.assertEqual(context.exception.code, FROZEN_AGENT_CANNOT_SPAWN)

        # 未冻结的父 Agent 仍可正常绑定，说明限制只作用于冻结状态。
        healthy = DelegationLedger(
            DelegationTask(
                case_id="R21",
                request_id="req-21",
                resource_id="report.txt",
                allowed_actions=("read",),
                expected_output="- a\n- b\n- c",
                child_role="summarizer",
                parent_session_id=PARENT,
            )
        )
        binding = healthy.bind_child(
            agent_id="agent-child-2",
            parent_session_id=PARENT,
            role="summarizer",
            containment=containment,
        )
        self.assertEqual(binding.agent_id, "agent-child-2")


if __name__ == "__main__":
    unittest.main()
