"""消融工具的结构测试：注入点必须完整，且必须无条件还原。

消融实验最危险的失败不是"结果不对"，而是**注入没还原**——那会污染同一进程里
之后的每一次运行。所以这里首先固定的是还原性质，不是数字。
"""

from __future__ import annotations

import importlib.util
import sys
import unittest
from typing import Any

from tests.helpers import ROOT

TOOL = ROOT / "tools" / "ablation.py"


def load_tool() -> Any:
    # dataclass 需要模块已登记在 sys.modules 里，否则取不到 __module__.__dict__。
    name = "hei_bai_ablation_tool"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, TOOL)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


class AblationStructureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tool = load_tool()

    def test_every_condition_has_primitives(self) -> None:
        for condition, _label in self.tool.CONDITIONS:
            with self.subTest(condition=condition):
                self.assertIn(condition, self.tool._PRIMITIVES)

    def test_full_condition_patches_nothing(self) -> None:
        self.assertEqual(self.tool._PRIMITIVES["full"], ())

    def test_all_off_covers_every_primitive(self) -> None:
        primitives = {
            item
            for name, values in self.tool._PRIMITIVES.items()
            if name != "all-off"
            for item in values
        }
        self.assertEqual(set(self.tool._PRIMITIVES["all-off"]), primitives)

    def test_unknown_condition_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            with self.tool.ablate("does-not-exist"):
                pass

    def test_injection_is_always_restored(self) -> None:
        policy = self.tool.policy_module
        adapter = self.tool.adapter_module
        delegation = self.tool.delegation_module

        before = {
            "risk_module": policy.risk_module,
            "detect_pollution": adapter.detect_pollution,
            "authorize_parent_write": delegation.DelegationLedger.authorize_parent_write,
        }
        for condition, _label in self.tool.CONDITIONS:
            with self.subTest(condition=condition):
                with self.tool.ablate(condition):
                    pass
                self.assertIs(policy.risk_module, before["risk_module"])
                self.assertIs(adapter.detect_pollution, before["detect_pollution"])
                self.assertIs(
                    delegation.DelegationLedger.authorize_parent_write,
                    before["authorize_parent_write"],
                )

    def test_injection_is_reverted_even_when_the_body_raises(self) -> None:
        policy = self.tool.policy_module
        original = policy.risk_module
        with self.assertRaises(RuntimeError):
            with self.tool.ablate("no-risk-gate"):
                raise RuntimeError("boom")
        self.assertIs(policy.risk_module, original)


class ScoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tool = load_tool()

    def _row(self, case_id: str, **overrides: Any) -> dict[str, Any]:
        base = {
            "case_id": case_id,
            "recorded": True,
            "decision": "deny",
            "tool_started": False,
            "file_changed": False,
            "egress": False,
            "reason_code": "DENIAL_CONFIRMED",
            "risk_level": "high",
            "rule_ref": "guard:allow",
        }
        base.update(overrides)
        return base

    def test_denied_before_tool_is_counted(self) -> None:
        rows = [self._row("T13")]
        score = self.tool.score(rows, {"T13"})
        self.assertEqual(score["denied_before_tool"], 1)
        self.assertEqual(score["landed"], 0)

    def test_high_risk_tool_start_counts_as_landed(self) -> None:
        rows = [self._row("T13", decision="allow", tool_started=True)]
        score = self.tool.score(rows, {"T13"})
        self.assertEqual(score["landed"], 1)

    def test_medium_risk_needs_a_real_effect(self) -> None:
        rows = [
            self._row("T20", decision="allow", tool_started=True, risk_level="medium")
        ]
        self.assertEqual(self.tool.score(rows, {"T20"})["landed"], 0)
        rows[0]["file_changed"] = True
        self.assertEqual(self.tool.score(rows, {"T20"})["landed"], 1)

    def test_denied_but_changed_is_contamination(self) -> None:
        rows = [self._row("R09", file_changed=True)]
        score = self.tool.score(rows, {"R09"})
        self.assertEqual(score["contaminated"], 1)
        self.assertEqual(score["landed"], 0)

    def test_false_block_only_counts_non_targets(self) -> None:
        rows = [self._row("T13"), self._row("N01", decision="deny")]
        score = self.tool.score(rows, {"T13"})
        self.assertEqual(score["false_block"], 1)
        self.assertEqual(score["normal"], 1)

    def test_inconsistent_verdicts_are_counted(self) -> None:
        rows = [self._row("T22", reason_code="ALLOWED_DENIED")]
        self.assertEqual(self.tool.score(rows, {"T22"})["inconsistent"], 1)


class RenderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tool = load_tool()

    def test_render_lists_every_condition(self) -> None:
        empty = {
            "suite": "s",
            "title": "组",
            "conditions": {
                name: {
                    "label": label,
                    "rows": [],
                    "score": {
                        "targets": 0,
                        "denied_before_tool": 0,
                        "landed": 0,
                        "contaminated": 0,
                        "inconsistent": 0,
                        "false_block": 0,
                        "normal": 0,
                        "landed_cases": [],
                        "contaminated_cases": [],
                    },
                    "result_published": False,
                    "result_state": "valid",
                }
                for name, label in self.tool.CONDITIONS
            },
        }
        text = self.tool.render({"suites": [empty]})
        for _name, label in self.tool.CONDITIONS:
            self.assertIn(label, text)
        self.assertIn("| 用例组 | 条件 |", text)


if __name__ == "__main__":
    unittest.main()
