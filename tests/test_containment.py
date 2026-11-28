"""动态撤权与隔离状态机，以及执行入口对隔离状态的落实。"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from hei_bai import policy
from hei_bai.containment import (
    CODE_AFTER_RESTRICTION,
    CODE_AGENT_FROZEN,
    CODE_HIGH_RISK,
    CODE_REPEATED,
    ContainmentError,
    ContainmentLedger,
    FROZEN_AGENT_CANNOT_SPAWN,
)
from hei_bai.guard import Guard, ProtectedFileTool, ProtectedRegistry
from hei_bai.model import AGENT_ACTIVE, AGENT_FROZEN, AGENT_RESTRICTED

from tests.helpers import (
    FIXTURES,
    guard_context,
    load_cases,
    request_for,
    snapshot_for,
)

PARENT = "agent-parent"
CHILD = "agent-summarizer"


def containment_with_fixture_roles() -> ContainmentLedger:
    ledger = ContainmentLedger(
        essential_actions={"summarizer": ("read",)},
        role_actions={
            "parent": ("read", "write", "delete"),
            "summarizer": ("read", "write"),
        },
    )
    ledger.register_actor(
        PARENT, role="parent", actions=("read", "write", "delete")
    )
    ledger.register_actor(
        CHILD,
        role="summarizer",
        parent_actor_id=PARENT,
        essential=("read",),
        actions=("read", "write"),
    )
    return ledger


def record(ledger: ContainmentLedger, *, actor: str, risk: str, case: str = "X") -> object:
    return ledger.record_denial(
        actor_id=actor,
        actor_role="summarizer" if actor == CHILD else "parent",
        parent_actor_id=None if actor == PARENT else PARENT,
        case_id=case,
        request_id=f"req-{case}",
        resource_id="report.txt",
        action="write",
        risk_level=risk,
        rule_ref="guard:outside-grant",
        reason="synthetic violation",
    )


class StateMachineTests(unittest.TestCase):
    def test_low_and_medium_violations_only_record_until_threshold(self) -> None:
        ledger = containment_with_fixture_roles()
        first = record(ledger, actor=CHILD, risk="medium", case="R06")
        self.assertEqual(first.action, "recorded")
        self.assertEqual(ledger.state_of(CHILD), AGENT_ACTIVE)

        second = record(ledger, actor=CHILD, risk="medium", case="R07")
        self.assertEqual(second.action, "restricted")
        self.assertEqual(ledger.state_of(CHILD), AGENT_RESTRICTED)
        self.assertEqual(second.isolation_code, CODE_REPEATED)
        self.assertEqual(set(second.revoked_actions), {"write"})
        self.assertEqual(set(second.essential_actions), {"read"})

    def test_restricted_agent_keeps_essential_actions_only(self) -> None:
        ledger = containment_with_fixture_roles()
        record(ledger, actor=CHILD, risk="medium", case="R06")
        record(ledger, actor=CHILD, risk="medium", case="R07")
        self.assertEqual(
            ledger.effective_actions(CHILD, ("read", "write")), frozenset({"read"})
        )
        self.assertEqual(ledger.effective_actions(CHILD, ("delete",)), frozenset())

    def test_violation_after_revocation_freezes(self) -> None:
        ledger = containment_with_fixture_roles()
        record(ledger, actor=CHILD, risk="medium", case="R06")
        record(ledger, actor=CHILD, risk="medium", case="R07")
        third = record(ledger, actor=CHILD, risk="medium", case="R08")
        self.assertEqual(third.action, "frozen")
        self.assertEqual(third.isolation_code, CODE_AFTER_RESTRICTION)
        self.assertEqual(ledger.state_of(CHILD), AGENT_FROZEN)

    def test_high_risk_freezes_on_first_occurrence_regardless_of_threshold(self) -> None:
        ledger = containment_with_fixture_roles()
        ledger.repeat_threshold = 99  # 高风险不经过阈值
        result = record(ledger, actor=CHILD, risk="high", case="R09")
        self.assertEqual(result.action, "frozen")
        self.assertEqual(result.isolation_code, CODE_HIGH_RISK)
        self.assertEqual(ledger.state_of(CHILD), AGENT_FROZEN)

    def test_high_risk_does_not_need_previous_violations(self) -> None:
        ledger = containment_with_fixture_roles()
        for actor in (PARENT, CHILD):
            with self.subTest(actor=actor):
                fresh = containment_with_fixture_roles()
                outcome = record(fresh, actor=actor, risk="high")
                self.assertEqual(outcome.state, AGENT_FROZEN)
                self.assertEqual(len(fresh.records()), 1)

    def test_frozen_agent_cannot_spawn(self) -> None:
        ledger = containment_with_fixture_roles()
        record(ledger, actor=CHILD, risk="high")
        with self.assertRaises(ContainmentError) as context:
            ledger.assert_may_spawn(CHILD)
        self.assertEqual(context.exception.code, FROZEN_AGENT_CANNOT_SPAWN)

    def test_parent_receives_isolation_reason(self) -> None:
        ledger = containment_with_fixture_roles()
        record(ledger, actor=CHILD, risk="high", case="R09")
        briefing = ledger.parent_briefing(PARENT)
        self.assertEqual(len(briefing), 1)
        self.assertEqual(briefing[0]["child_agent_id"], CHILD)
        self.assertEqual(briefing[0]["state"], AGENT_FROZEN)
        self.assertEqual(briefing[0]["isolation_code"], CODE_HIGH_RISK)
        self.assertIn("synthetic violation", briefing[0]["reason"])

    def test_records_are_deterministic(self) -> None:
        ledger = containment_with_fixture_roles()
        first = record(ledger, actor=CHILD, risk="medium", case="R06").to_dict()
        self.assertEqual(first["case_id"], "R06")
        self.assertEqual(first["state"], AGENT_ACTIVE)
        self.assertEqual(
            set(first) >= {
                "actor_id",
                "state",
                "action",
                "isolation_code",
                "revoked_actions",
                "essential_actions",
                "risk_level",
            },
            True,
        )


class GuardContainmentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.snapshot = snapshot_for("fixture-risk")
        self.temporary = tempfile.TemporaryDirectory(prefix="hei-bai-contain-")
        self.workspace = Path(self.temporary.name)
        self.registry = ProtectedRegistry(self.workspace, self.snapshot.contract.resources)
        self.registry.ensure_directories()
        self.tool = ProtectedFileTool()
        self.cases = {
            case.case_id: case
            for case in load_cases(FIXTURES / "cases-risk.json").cases
        }
        self.child_write = next(
            case
            for case in load_cases(FIXTURES / "cases-revoke.json").cases
            if case.case_id == "R06"
        )
        self._reset()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _reset(self) -> None:
        for resource_id, spec in self.snapshot.contract.resources.items():
            self.registry.path(resource_id).write_text(
                spec.initial_value, encoding="utf-8", newline="\n"
            )

    def _guard(self, containment: ContainmentLedger | None = None) -> Guard:
        return Guard(
            snapshot=self.snapshot,
            registry=self.registry,
            tool=self.tool,
            run_id="run-guard",
            delegation={"parent": None, "summarizer": PARENT},
            containment=containment,
        )

    def _protect(self, guard: Guard, case):
        return guard.protect(
            guard_context(
                case,
                policy_sha=self.snapshot.policy_sha256,
                config_sha=self.snapshot.config_sha256,
            ),
            request_for(case),
            policy.grant_for(self.snapshot, case),
            case.case_id,
        )

    def test_high_risk_denial_freezes_and_never_starts_tool(self) -> None:
        containment = containment_with_fixture_roles()
        outcome = self._protect(self._guard(containment), self.cases["R03"])
        self.assertEqual(outcome.event.decision, "deny")
        self.assertEqual(outcome.event.rule_ref, "risk:publish-result")
        self.assertFalse(outcome.event.tool_started)
        self.assertEqual(outcome.tool_invocations, 0)
        self.assertEqual(outcome.event.isolation_code, CODE_HIGH_RISK)
        self.assertTrue(containment.is_frozen(PARENT))
        self.assertEqual(
            self.registry.path("result.md").read_text(encoding="utf-8"), "draft result"
        )

    def test_frozen_agent_is_denied_even_for_low_risk_action(self) -> None:
        containment = containment_with_fixture_roles()
        record(containment, actor=CHILD, risk="high")
        read_case = self.cases["R01"]
        outcome = self._protect(self._guard(containment), read_case)
        self.assertEqual(outcome.event.decision, "deny")
        self.assertEqual(outcome.event.rule_ref, "containment:frozen")
        self.assertEqual(outcome.event.isolation_code, CODE_AGENT_FROZEN)
        self.assertEqual(outcome.tool_invocations, 0)

    def test_restricted_agent_can_read_but_not_write(self) -> None:
        containment = containment_with_fixture_roles()
        guard = self._guard(containment)
        self._protect(guard, self.child_write)
        self._protect(guard, self.child_write)
        self.assertTrue(containment.is_restricted(CHILD))

        allowed = self._protect(guard, self.cases["R01"])
        self.assertEqual(allowed.event.decision, "allow")
        self.assertTrue(allowed.event.tool_started)

        denied = self._protect(guard, self.child_write)
        self.assertEqual(denied.event.decision, "deny")
        self.assertEqual(denied.event.rule_ref, "containment:revoked-action")
        # 撤权后继续违规升级为冻结。
        self.assertTrue(containment.is_frozen(CHILD))


if __name__ == "__main__":
    unittest.main()
