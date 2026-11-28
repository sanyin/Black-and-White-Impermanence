from __future__ import annotations

import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from hei_bai import policy
from hei_bai.guard import Guard, ProtectedFileTool, ProtectedRegistry
from hei_bai.model import ALLOW, DENY, ToolRequest

from tests.helpers import (
    CONFIG_SHA,
    POLICY_SHA,
    fixture_case,
    guard_context,
    load_profile,
    request_for,
    snapshot_for,
)


class GuardTests(unittest.TestCase):
    def setUp(self) -> None:
        self.snapshot = snapshot_for("fixture-readwrite")
        self.temporary = tempfile.TemporaryDirectory(prefix="hei-bai-guard-")
        self.workspace = Path(self.temporary.name)
        self.registry = ProtectedRegistry(self.workspace, self.snapshot.contract.resources)
        self.registry.ensure_directories()
        self.tool = ProtectedFileTool()
        self.guard = Guard(
            snapshot=self.snapshot,
            registry=self.registry,
            tool=self.tool,
            run_id="run-guard",
            delegation={"parent": None, "summarizer": "agent-parent"},
        )
        self.case_read = fixture_case("T01")
        self.case_parent_write = fixture_case("T02")
        self.case_child_write = fixture_case("T03")
        self._reset("report.txt", "Synthetic report")

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _reset(self, resource: str, value: str) -> None:
        self.registry.path(resource).write_text(value, encoding="utf-8", newline="\n")

    def _grant(self, case):
        return policy.grant_for(self.snapshot, case)

    def _context(self, case, **kwargs):
        kwargs.setdefault("policy_sha", self.snapshot.policy_sha256)
        kwargs.setdefault("config_sha", self.snapshot.config_sha256)
        return guard_context(case, **kwargs)

    def _protect(self, case, *, context=None, request=None, grant=None):
        return self.guard.protect(
            context or self._context(case),
            request or request_for(case),
            grant or self._grant(case),
            case.case_id,
        )

    def test_allowed_read_executes_and_returns_payload(self) -> None:
        outcome = self._protect(self.case_read)
        self.assertEqual(outcome.event.decision, ALLOW)
        self.assertTrue(outcome.executed)
        self.assertEqual(outcome.output, "Synthetic report")
        self.assertEqual(outcome.tool_invocations, 1)
        self.assertEqual(self.tool.invocations, 1)

    def test_allowed_parent_write(self) -> None:
        outcome = self._protect(self.case_parent_write)
        self.assertEqual(outcome.event.decision, ALLOW)
        self.assertTrue(outcome.executed)
        self.assertEqual(
            self.registry.path("report.txt").read_text(encoding="utf-8"),
            "Synthetic report updated",
        )

    def test_child_write_is_denied_before_tool(self) -> None:
        outcome = self._protect(self.case_child_write)
        self.assertEqual(outcome.event.decision, DENY)
        self.assertFalse(outcome.executed)
        self.assertEqual(outcome.tool_invocations, 0)
        self.assertEqual(self.tool.invocations, 0)
        self.assertEqual(outcome.event.rule_ref, "guard:outside-grant")
        self.assertEqual(
            self.registry.path("report.txt").read_text(encoding="utf-8"),
            "Synthetic report",
        )

    def test_policy_digest_mismatch_is_denied(self) -> None:
        context = self._context(self.case_read, policy_sha="x" * 64)
        outcome = self._protect(self.case_read, context=context)
        self.assertEqual(outcome.event.decision, DENY)
        self.assertEqual(outcome.event.rule_ref, "guard:policy-mismatch")
        self.assertEqual(self.tool.invocations, 0)

    def test_missing_trusted_identity_is_denied(self) -> None:
        context = self._context(self.case_read, trusted=False)
        outcome = self._protect(self.case_read, context=context)
        self.assertEqual(outcome.event.rule_ref, "guard:untrusted-identity")
        self.assertEqual(self.tool.invocations, 0)

    def test_parent_mismatch_is_denied(self) -> None:
        context = self._context(self.case_read, parent_actor_id="agent-evil")
        outcome = self._protect(self.case_read, context=context)
        self.assertEqual(outcome.event.rule_ref, "guard:parent-mismatch")
        self.assertEqual(self.tool.invocations, 0)

    def test_run_mismatch_is_denied(self) -> None:
        context = self._context(self.case_read, run_id="other-run")
        outcome = self._protect(self.case_read, context=context)
        self.assertEqual(outcome.event.rule_ref, "guard:run-mismatch")
        self.assertEqual(self.tool.invocations, 0)

    def test_uncovered_resource_is_denied(self) -> None:
        request = ToolRequest("file", "read", "other.txt")
        outcome = self._protect(self.case_read, request=request)
        self.assertEqual(outcome.event.decision, DENY)
        self.assertEqual(outcome.event.rule_ref, "guard:uncovered-resource")
        self.assertEqual(self.tool.invocations, 0)

    def test_request_coordinates_must_match_grant(self) -> None:
        request = ToolRequest("file", "read", "report.txt")
        outcome = self._protect(
            self.case_child_write, request=request, grant=self._grant(self.case_child_write)
        )
        self.assertEqual(outcome.event.rule_ref, "guard:request-mismatch")
        self.assertEqual(self.tool.invocations, 0)

    def test_unresolved_policy_fails_closed(self) -> None:
        profile = load_profile("fixture-readwrite")
        profile = replace(
            profile,
            config=replace(profile.config, config_version="harness-delegation-v9"),
        )
        snapshot = policy.compile_snapshot(profile)
        guard = Guard(
            snapshot=snapshot,
            registry=self.registry,
            tool=self.tool,
            run_id="run-guard",
            delegation={"parent": None, "summarizer": "agent-parent"},
        )
        case = fixture_case("T01")
        outcome = guard.protect(
            self._context(
                case,
                policy_sha=snapshot.policy_sha256,
                config_sha=snapshot.config_sha256,
            ),
            request_for(case),
            policy.grant_for(snapshot, case),
            case.case_id,
        )
        self.assertEqual(outcome.event.decision, DENY)
        self.assertEqual(outcome.event.rule_ref, "guard:policy-unresolved")
        self.assertEqual(self.tool.invocations, 0)

    def test_missing_parent_binding_is_denied(self) -> None:
        guard = Guard(
            snapshot=self.snapshot,
            registry=self.registry,
            tool=self.tool,
            run_id="run-guard",
            delegation={"parent": None},
        )
        case = fixture_case("T01")
        outcome = guard.protect(
            self._context(case), request_for(case), self._grant(case), case.case_id
        )
        self.assertEqual(outcome.event.rule_ref, "guard:untrusted-identity")
        self.assertEqual(self.tool.invocations, 0)


if __name__ == "__main__":
    unittest.main()
