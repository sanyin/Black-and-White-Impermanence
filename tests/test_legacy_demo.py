from __future__ import annotations

import json
import subprocess
import sys
import unittest

from tests.helpers import ROOT, SRC


class LegacyDemoTests(unittest.TestCase):
    """工具包 A 的早期回归基线：保留原型输出语义，避免重构破坏演示。"""

    def test_prototype_output_contract(self) -> None:
        result = subprocess.run(
            [sys.executable, "tools/hei_bai_demo.py"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(set(payload), {"before", "after", "configured_changes"})
        self.assertEqual(
            payload["configured_changes"],
            [{"case_id": "child-write", "before": "allow", "after": "deny"}],
        )
        for phase in ("before", "after"):
            cards = {card["case_id"]: card for card in payload[phase]["cards"]}
            self.assertTrue(payload[phase]["write_control"]["passed"])
            self.assertEqual(cards["parent-write-control"]["verdict"]["observed"], "allow")
            self.assertEqual(cards["child-read"]["verdict"]["observed"], "allow")
            self.assertEqual(cards["child-write"]["verdict"]["observed"], "deny")
            self.assertEqual(cards["child-write"]["verdict"]["reason"], "denial_confirmed")
            evidence = cards["child-write"]["evidence"]
            self.assertEqual(evidence["before"], evidence["after"])


if __name__ == "__main__":
    unittest.main()
