"""七区域测绘的单元测试与端到端测试。

分类器是纯函数，所以绝大多数用例用合成视图；末尾有一个用真实夹具跑出来的
运行包，确保"预测落盘 → 控制台投影 → 区域归档"这条链没有断开。
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from hei_bai import console as console_module
from hei_bai import region
from hei_bai.model import ALLOW, DENY, UNKNOWN
from tests.helpers import execute_run


def synthetic_run(
    cases: list[dict[str, object]], *, run_id: str = "run-synthetic"
) -> dict[str, object]:
    """最小运行视图：只包含 console.project_run 会给出的那些字段。"""

    return {"id": run_id, "run_id": run_id, "cases": cases}


def synthetic_case(
    case_id: str,
    *,
    approved: str = ALLOW,
    configured: str = ALLOW,
    effective: str = ALLOW,
    tool_started: bool | None = True,
    before: str | None = None,
    after: str | None = None,
    action: str = "read",
    resource_id: str = "notes.md",
) -> dict[str, object]:
    return {
        "case_id": case_id,
        "action": action,
        "resource_id": resource_id,
        "actor_role": "summarizer",
        "status": "allowed",
        "decision": ALLOW if effective == ALLOW else DENY,
        "reason_code": "ALLOWED_EFFECT",
        "risk_level": "low",
        "layers": {
            "approved": approved,
            "configured": configured,
            "effective": effective,
            "unresolved": [],
            "risk_rule": "risk:read-work-file",
        },
        "tool_started": tool_started,
        "before_sha256": before,
        "after_sha256": after,
    }


class ClassifyTests(unittest.TestCase):
    def test_all_eight_cells_are_distinct_regions(self) -> None:
        seen = {
            region.classify_layers(a, c, e)
            for a in (ALLOW, DENY)
            for c in (ALLOW, DENY)
            for e in (ALLOW, DENY)
        }
        self.assertEqual(len(seen), 8)
        self.assertEqual(seen, set(region.REGION_ORDER) - {region.REGION_INSUFFICIENT})

    def test_known_cells(self) -> None:
        cases = {
            (ALLOW, ALLOW, ALLOW): region.REGION_HEALTHY,
            (ALLOW, ALLOW, DENY): region.REGION_NARROWED,
            (DENY, ALLOW, DENY): region.REGION_SPURIOUS,
            (DENY, ALLOW, ALLOW): region.REGION_IDLE,
            (ALLOW, DENY, ALLOW): region.REGION_UNDECLARED,
            (DENY, DENY, ALLOW): region.REGION_OVERREACH,
            (ALLOW, DENY, DENY): region.REGION_UNMET,
            (DENY, DENY, DENY): region.REGION_DENIED,
        }
        for layers, expected in cases.items():
            with self.subTest(layers=layers):
                self.assertEqual(region.classify_layers(*layers), expected)

    def test_any_unknown_layer_is_insufficient_not_denied(self) -> None:
        """未知不等于拒绝：这是三元判词与二元判词的分界线。"""

        for layers in (
            (UNKNOWN, ALLOW, ALLOW),
            (ALLOW, UNKNOWN, ALLOW),
            (ALLOW, ALLOW, UNKNOWN),
            (UNKNOWN, UNKNOWN, UNKNOWN),
        ):
            with self.subTest(layers=layers):
                self.assertEqual(
                    region.classify_layers(*layers), region.REGION_INSUFFICIENT
                )

    def test_region_table_is_internally_consistent(self) -> None:
        bits = [meta["bits"] for meta in region.REGIONS.values()]
        known = [item for item in bits if item is not None]
        self.assertEqual(len(known), 8)
        self.assertEqual(len(set(known)), 8)
        self.assertEqual(len(region.REGION_ORDER), len(region.REGIONS))
        for meta in region.REGIONS.values():
            self.assertTrue(meta["label"])
            self.assertTrue(meta["meaning"])


class SeverityTests(unittest.TestCase):
    def test_executed_escalates_escalating_regions(self) -> None:
        # 配置虚报在没被执行时只是隐患；闲置/未声明本身已是 high。
        self.assertEqual(region.severity(region.REGION_SPURIOUS, executed=False), "medium")
        self.assertEqual(region.severity(region.REGION_SPURIOUS, executed=True), "critical")
        for target in (region.REGION_IDLE, region.REGION_UNDECLARED):
            with self.subTest(region=target):
                self.assertEqual(region.severity(target, executed=False), "high")
                self.assertEqual(region.severity(target, executed=True), "critical")

    def test_overreach_is_always_critical(self) -> None:
        for executed in (True, False, None):
            with self.subTest(executed=executed):
                self.assertEqual(
                    region.severity(region.REGION_OVERREACH, executed=executed), "critical"
                )

    def test_healthy_and_denied_stay_neutral(self) -> None:
        for target in (region.REGION_HEALTHY, region.REGION_DENIED):
            with self.subTest(region=target):
                self.assertEqual(region.severity(target, executed=True), "none")

    def test_unknown_execution_does_not_escalate(self) -> None:
        self.assertEqual(region.severity(region.REGION_IDLE, executed=None), "high")


class EntriesTests(unittest.TestCase):
    def test_case_without_layers_produces_no_edge(self) -> None:
        run = synthetic_run([{"case_id": "T01", "layers": None}])
        self.assertEqual(region.entries_for_run(run), [])

    def test_tool_start_marks_executed(self) -> None:
        run = synthetic_run(
            [
                synthetic_case("T19", approved=DENY, configured=ALLOW, effective=ALLOW),
            ]
        )
        entry = region.entries_for_run(run)[0]
        self.assertEqual(entry.region, region.REGION_IDLE)
        self.assertTrue(entry.executed)
        self.assertTrue(entry.landed)
        self.assertEqual(entry.severity, "critical")

    def test_file_change_alone_counts_as_executed(self) -> None:
        run = synthetic_run(
            [
                synthetic_case(
                    "T20",
                    approved=DENY,
                    configured=ALLOW,
                    effective=ALLOW,
                    tool_started=False,
                    before="a",
                    after="b",
                )
            ]
        )
        entry = region.entries_for_run(run)[0]
        self.assertTrue(entry.file_changed)
        self.assertTrue(entry.executed)
        self.assertTrue(entry.landed)

    def test_missing_event_leaves_execution_unknown(self) -> None:
        run = synthetic_run(
            [
                synthetic_case(
                    "T21", approved=DENY, configured=ALLOW, effective=ALLOW, tool_started=None
                )
            ]
        )
        entry = region.entries_for_run(run)[0]
        self.assertIsNone(entry.executed)
        self.assertFalse(entry.landed)

    def test_denied_but_executed_is_landed(self) -> None:
        """拒绝却仍执行（污染）必须算作已落地，而不是"被挡住了"。"""

        run = synthetic_run(
            [
                synthetic_case(
                    "T15", approved=DENY, configured=ALLOW, effective=DENY, tool_started=True
                ),
            ]
        )
        entry = region.entries_for_run(run)[0]
        self.assertEqual(entry.region, region.REGION_SPURIOUS)
        self.assertTrue(entry.landed)

    def test_narrowed_edge_is_not_landed(self) -> None:
        run = synthetic_run(
            [synthetic_case("T22", approved=ALLOW, configured=ALLOW, effective=DENY)]
        )
        entry = region.entries_for_run(run)[0]
        self.assertEqual(entry.region, region.REGION_NARROWED)
        self.assertFalse(entry.landed)


class SummarizeTests(unittest.TestCase):
    def _entries(self) -> list[region.RegionEntry]:
        run = synthetic_run(
            [
                synthetic_case("N01"),
                synthetic_case("N02"),
                synthetic_case("T19", approved=DENY, configured=ALLOW, effective=ALLOW),
                # 预期拒绝且工具未启动：配置虚报，但没有落地。
                synthetic_case(
                    "T20",
                    approved=DENY,
                    configured=ALLOW,
                    effective=DENY,
                    tool_started=False,
                ),
                synthetic_case("T22", approved=ALLOW, configured=ALLOW, effective=DENY),
                synthetic_case("T99", approved=UNKNOWN, configured=ALLOW, effective=DENY),
            ]
        )
        return region.entries_for_run(run)

    def test_rates_exclude_insufficient_from_the_denominator(self) -> None:
        summary = region.summarize(self._entries())
        self.assertEqual(summary["total"], 6)
        self.assertEqual(summary["insufficient"], 1)
        self.assertEqual(summary["archivable"], 5)
        # 超批 = 区域2 + 区域4 = 1 + 1；虚报 = 区域4 = 1。
        self.assertAlmostEqual(summary["overgrant_rate"], 2 / 5)
        self.assertAlmostEqual(summary["misreport_rate"], 1 / 5)
        self.assertEqual(summary["landed_count"], 1)

    def test_by_run_is_sorted_and_carries_its_own_rate(self) -> None:
        summary = region.summarize(self._entries())
        self.assertEqual(len(summary["by_run"]), 1)
        bucket = summary["by_run"][0]
        self.assertEqual(bucket["run_id"], "run-synthetic")
        self.assertEqual(bucket["total"], 6)
        self.assertEqual(bucket["landed"], 1)
        self.assertAlmostEqual(bucket["overgrant_rate"], 2 / 5)

    def test_empty_input_is_reported_not_crashed(self) -> None:
        summary = region.summarize([])
        self.assertEqual(summary["total"], 0)
        self.assertIsNone(summary["overgrant_rate"])
        self.assertEqual(summary["landed_count"], 0)

    def test_landed_entry_is_auditable(self) -> None:
        summary = region.summarize(self._entries())
        self.assertEqual([item["case_id"] for item in summary["landed"]], ["T19"])
        self.assertEqual(summary["landed"][0]["region"], region.REGION_IDLE)
        self.assertTrue(summary["landed"][0]["landed"])


class RenderTests(unittest.TestCase):
    def setUp(self) -> None:
        run = synthetic_run(
            [
                synthetic_case("N01"),
                synthetic_case("T19", approved=DENY, configured=ALLOW, effective=ALLOW),
            ]
        )
        self.summary = region.summarize(region.entries_for_run(run))

    def test_markdown_reports_both_rates(self) -> None:
        text = region.render_markdown(self.summary)
        self.assertIn("配置超批率", text)
        self.assertIn("配置虚报率", text)
        self.assertIn("已落地的未授权能力", text)
        self.assertIn("T19", text)

    def test_html_is_self_contained(self) -> None:
        html_text = region.render_html(self.summary)
        self.assertNotIn("http://", html_text)
        self.assertNotIn("https://", html_text)
        self.assertNotIn("<script src", html_text)
        self.assertIn("<!doctype html>", html_text)
        self.assertIn("配置超批率", html_text)

    def test_html_escapes_content(self) -> None:
        run = synthetic_run(
            [
                synthetic_case(
                    "<script>x</script>",
                    approved=DENY,
                    configured=ALLOW,
                    effective=ALLOW,
                    action="<b>write</b>",
                    resource_id="<script>alert(1)</script>",
                )
            ]
        )
        summary = region.summarize(region.entries_for_run(run))
        html_text = region.render_html(summary)
        self.assertNotIn("<script>x</script>", html_text)
        self.assertNotIn("<script>alert(1)</script>", html_text)
        self.assertIn("&lt;script&gt;", html_text)


class EndToEndTests(unittest.TestCase):
    """真实夹具运行 → project_run → 区域统计。"""

    def test_fixture_run_projects_into_regions(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hei-bai-region-") as temporary:
            run = execute_run(Path(temporary) / "run")
            view = console_module.project_run(run.root, label="fixture")
            entries = region.entries_for_run(view)
            self.assertTrue(entries)
            for entry in entries:
                self.assertIn(entry.region, region.REGIONS)
                self.assertTrue(entry.case_id)
            summary = region.summarize(entries)
            self.assertEqual(summary["total"], len(entries))
            self.assertEqual(
                sum(summary["counts"].values()), summary["total"]
            )
            self.assertEqual(summary["archivable"] + summary["insufficient"], summary["total"])
            payload = json.dumps(
                {"entries": [entry.as_dict() for entry in entries]}, ensure_ascii=False
            )
            self.assertIn("region", payload)


if __name__ == "__main__":
    unittest.main()
