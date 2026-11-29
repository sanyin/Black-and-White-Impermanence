"""3D 因果司数字孪生页：离线、数据映射与导览。"""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from hei_bai import console, twin_page

from tests.helpers import ROOT

EVIDENCE = ROOT / "docs" / "evidence"


class TwinPageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        runs = [
            EVIDENCE / "codex-0.171" / "p0-guarded-run",
            EVIDENCE / "containment-v1" / "t15-restore",
            EVIDENCE / "codex-0.171" / "fault-timeout",
        ]
        runs = [path for path in runs if (path / "manifest.json").is_file()]
        if not runs:
            raise unittest.SkipTest("缺少真实证据包")
        cls.dataset = console.build_dataset(runs, title="因果司测试")
        cls.html = twin_page.render_twin(cls.dataset, title="因果司测试")

    def test_self_contained_and_offline(self) -> None:
        for marker in (
            "<script src=",
            "<link ",
            "fetch(",
            "XMLHttpRequest",
            "http://",
            "https://",
            "three.min.js",
            "cdn.",
        ):
            with self.subTest(marker=marker):
                self.assertNotIn(marker, self.html)
        self.assertIn('id="dataset"', self.html)
        self.assertIn("因果司", self.html)

    def test_ten_buildings_are_all_mapped(self) -> None:
        for node_id in (
            "contract",
            "identity",
            "trial",
            "read",
            "receipt",
            "summary",
            "gate",
            "tool",
            "observe",
            "publish",
        ):
            with self.subTest(node=node_id):
                self.assertIn(f"id:'{node_id}'", self.html)

    def test_page_maps_real_evidence_not_decorative(self) -> None:
        self.assertIn("STATUS_COLOR", self.html)
        self.assertIn("statusFor", self.html)
        self.assertIn("decisiveNode", self.html)
        self.assertIn("tool_started", self.html)
        self.assertIn("raw/", self.html)
        self.assertIn("颜色只来自证据", self.html)

    def test_guided_tour_and_controls_exist(self) -> None:
        for marker in (
            "hb_twin_tour_v1",
            "拖拽，绕场一周",
            "点建筑，看证据",
            "播放行为链",
            "自动旋转",
            "重置视角",
            "滚轮",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, self.html)

    def test_dataset_is_embedded_verbatim(self) -> None:
        payload = json.dumps(self.dataset, ensure_ascii=False, sort_keys=True).replace("</", "<\\/")
        self.assertIn(payload, self.html)
        self.assertEqual(len(self.dataset["runs"]), 3)

    def test_deep_links_supported(self) -> None:
        for marker in ("q.get('run')", "q.get('case')", "q.get('node')", "has('notour')"):
            with self.subTest(marker=marker):
                self.assertIn(marker, self.html)

    def test_no_external_fonts(self) -> None:
        self.assertNotIn("@import", self.html)
        self.assertNotIn("fonts.googleapis", self.html)


if __name__ == "__main__":
    unittest.main()
