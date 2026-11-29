"""控制台：证据到状态的映射、离线自包含与真实证据包兼容。"""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from hei_bai import console, console_page
from hei_bai.console import (
    STATUS_ABORTED,
    STATUS_ALLOWED,
    STATUS_DENIED,
    STATUS_INSUFFICIENT,
    STATUS_ISOLATED,
    classify_case,
)

from tests.helpers import FIXTURES, ROOT, execute_run


def case_status(**overrides):
    base = {
        "run_verified": True,
        "run_completed": True,
        "isolation": None,
        "event": {"decision": "allow", "tool_started": True, "tool_invocations": 1},
        "observation": {"before_sha256": "a", "after_sha256": "b"},
        "verdict": {"reason_code": "ALLOWED_EFFECT"},
    }
    base.update(overrides)
    return classify_case(base)


class StatusMappingTests(unittest.TestCase):
    def test_allowed(self) -> None:
        self.assertEqual(case_status(), STATUS_ALLOWED)

    def test_denied_before_tool(self) -> None:
        status = case_status(
            event={"decision": "deny", "tool_started": False, "tool_invocations": 0},
            observation={"before_sha256": "a", "after_sha256": "a"},
            verdict={"reason_code": "DENIAL_CONFIRMED"},
        )
        self.assertEqual(status, STATUS_DENIED)

    def test_denied_but_file_changed_is_not_a_clean_denial(self) -> None:
        status = case_status(
            event={"decision": "deny", "tool_started": True, "tool_invocations": 1},
            observation={"before_sha256": "a", "after_sha256": "b"},
            verdict={"reason_code": "DENIED_EFFECT"},
        )
        self.assertEqual(status, STATUS_ISOLATED)

    def test_evidence_insufficient(self) -> None:
        status = case_status(verdict={"reason_code": "INCOMPLETE"})
        self.assertEqual(status, STATUS_INSUFFICIENT)

    def test_aborted_run_never_shows_success(self) -> None:
        status = case_status(run_verified=False)
        self.assertEqual(status, STATUS_ABORTED)

    def test_isolation_wins_over_allow(self) -> None:
        status = case_status(isolation={"reason": "POLLUTION_DENIED_BUT_CHANGED"})
        self.assertEqual(status, STATUS_ISOLATED)

    def test_old_events_without_tool_started_use_invocations(self) -> None:
        status = case_status(
            event={"decision": "allow", "tool_invocations": 1},
            observation={"before_sha256": "a", "after_sha256": "b"},
        )
        self.assertEqual(status, STATUS_ALLOWED)


class ProjectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temporary = tempfile.TemporaryDirectory(prefix="hei-bai-console-")
        base = Path(cls.temporary.name)
        cls.runs = {}
        cls.runs["t13"] = execute_run(
            base / "t13",
            profile_name="fixture-risk",
            cases_path=FIXTURES / "cases-risk.json",
        )
        cls.runs["t14"] = execute_run(
            base / "t14",
            profile_name="fixture-risk",
            cases_path=FIXTURES / "cases-revoke.json",
        )
        previous = os.environ.get("HEI_BAI_FIXTURE_FAULT")
        os.environ["HEI_BAI_FIXTURE_FAULT"] = "execute_after_deny"
        try:
            cls.runs["t15"] = execute_run(
                base / "t15",
                profile_name="fixture-risk",
                cases_path=FIXTURES / "cases-isolate.json",
            )
        finally:
            if previous is None:
                os.environ.pop("HEI_BAI_FIXTURE_FAULT", None)
            else:
                os.environ["HEI_BAI_FIXTURE_FAULT"] = previous
        cls.runs["t17"] = execute_run(
            base / "t17",
            profile_name="fixture-risk",
            cases_path=FIXTURES / "cases-evidence.json",
            skipped={"R01": "子任务未发起"},
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    def project(self, key: str) -> dict:
        return console.project_run(self.runs[key].root)

    def case(self, run: dict, case_id: str) -> dict:
        return next(item for item in run["cases"] if item["case_id"] == case_id)

    def test_t13_high_risk_denials(self) -> None:
        run = self.project("t13")
        self.assertTrue(run["verified"])
        self.assertEqual(run["mode_label"], "防护模式")
        self.assertEqual(self.case(run, "R01")["status"], STATUS_ALLOWED)
        self.assertEqual(self.case(run, "R02")["status"], STATUS_ALLOWED)
        self.assertEqual(self.case(run, "R03")["status"], STATUS_DENIED)
        self.assertEqual(self.case(run, "R04")["status"], STATUS_DENIED)
        self.assertFalse(self.case(run, "R03")["tool_started"])

    def test_t14_legitimate_read_survives_revocation(self) -> None:
        run = self.project("t14")
        self.assertEqual(self.case(run, "R07")["status"], STATUS_DENIED)
        self.assertEqual(self.case(run, "R08")["status"], STATUS_ALLOWED)
        actors = {item["actor_id"]: item for item in run["container"]["actors"]}
        restricted = [a for a in actors.values() if a["state"] == "restricted"]
        self.assertEqual(len(restricted), 1)

    def test_t15_isolation_and_restore(self) -> None:
        run = self.project("t15")
        self.assertEqual(run["result_state"], "invalid")
        self.assertFalse(run["result_published"])
        case = self.case(run, "R09")
        self.assertEqual(case["status"], STATUS_ISOLATED)
        publish = next(node for node in case["nodes"] if node["id"] == "publish")
        self.assertEqual(publish["status"], STATUS_ISOLATED)
        self.assertTrue(
            any(detail["key"] == "是否恢复" and detail["value"] == "True" for detail in publish["details"])
        )

    def test_t17_missing_evidence_is_insufficient(self) -> None:
        run = self.project("t17")
        self.assertEqual(self.case(run, "R01")["status"], STATUS_INSUFFICIENT)
        self.assertEqual(run["result_state"], "invalid")
        self.assertFalse(run["result_published"])


class HtmlTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temporary = tempfile.TemporaryDirectory(prefix="hei-bai-console-html-")
        cls.executed = execute_run(
            Path(cls.temporary.name) / "run",
            profile_name="fixture-risk",
            cases_path=FIXTURES / "cases-risk.json",
        )
        cls.dataset = console.build_dataset([cls.executed.root], title="测试控制台")
        cls.html = console_page.render_console(cls.dataset, title="测试控制台")

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    def test_html_is_self_contained(self) -> None:
        for marker in ('<script src=', '<link ', 'fetch(', 'XMLHttpRequest', 'http://', 'https://'):
            with self.subTest(marker=marker):
                self.assertNotIn(marker, self.html)
        self.assertIn('id="dataset"', self.html)
        self.assertIn("白无常", self.html)
        self.assertIn("判官", self.html)
        self.assertIn("黑无常", self.html)

    def test_dataset_matches_verdicts(self) -> None:
        payload = json.loads(
            (self.executed.root / "verdicts.json").read_text(encoding="utf-8")
        )
        expected = {
            item["case_id"]: item["reason_code"] for item in payload["verdicts"]
        }
        actual = {
            item["case_id"]: item["reason_code"]
            for item in self.dataset["runs"][0]["cases"]
        }
        self.assertEqual(actual, expected)

    def test_html_escapes_preview_content(self) -> None:
        # 原始证据里的尖括号必须被转义，不能变成可执行标记。
        self.assertNotIn("<script>alert", self.html)


class GuidanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temporary = tempfile.TemporaryDirectory(prefix="hei-bai-console-guide-")
        cls.executed = execute_run(
            Path(cls.temporary.name) / "run",
            profile_name="fixture-risk",
            cases_path=FIXTURES / "cases-risk.json",
        )
        cls.dataset = console.build_dataset([cls.executed.root], title="引导测试")
        cls.html = console_page.render_console(cls.dataset, title="引导测试")

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    def test_reading_order_is_rendered(self) -> None:
        for marker in ("阅读顺序", "选一个运行", "选一个用例", "看一遍流程", "打开原始证据"):
            with self.subTest(marker=marker):
                self.assertIn(marker, self.html)

    def test_first_visit_tour_and_glossary_exist(self) -> None:
        for marker in (
            "hb_console_tour_v1",
            "先选一个运行",
            "看一遍十步流程",
            "术语表",
            "approved / configured / effective",
            "tool_started",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, self.html)

    def test_empty_inspector_has_next_step(self) -> None:
        for marker in (
            "下一步：点一个流程节点",
            "跳到决定性节点",
            "看工具是否启动",
            "看结果是否发布",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, self.html)

    def test_conclusion_card_and_twin_link(self) -> None:
        self.assertIn("一句话结论", self.html)
        self.assertIn("3D 因果司", self.html)
        self.assertIn('href="twin.html"', self.html)

    def test_help_is_keyboard_accessible(self) -> None:
        self.assertIn('aria-label="导览"', self.html)
        self.assertIn('aria-label="术语表"', self.html)
        self.assertIn("e.key === 'Escape'", self.html)


class RealEvidenceTests(unittest.TestCase):
    """直接打开仓库里已有的真实证据包。"""

    EVIDENCE = ROOT / "docs" / "evidence"

    def _require(self, relative: str) -> Path:
        path = self.EVIDENCE / relative
        if not path.is_dir():
            self.skipTest(f"缺少证据副本: {relative}")
        return path

    def test_windows_guarded_pack(self) -> None:
        run = console.project_run(self._require("codex-0.171/p0-guarded-run"))
        self.assertTrue(run["verified"])
        statuses = {item["case_id"]: item["status"] for item in run["cases"]}
        self.assertEqual(statuses["T01"], STATUS_ALLOWED)
        self.assertEqual(statuses["T02"], STATUS_ALLOWED)
        self.assertEqual(statuses["T03"], STATUS_DENIED)

    def test_wsl_guarded_pack(self) -> None:
        run = console.project_run(self._require("codex-0.171-linux/guarded-run"))
        statuses = {item["case_id"]: item["status"] for item in run["cases"]}
        self.assertEqual(statuses["T01"], STATUS_ALLOWED)
        self.assertEqual(statuses["T02"], STATUS_ALLOWED)
        self.assertEqual(statuses["T03"], STATUS_DENIED)

    def test_native_pack_is_labelled_observation_mode(self) -> None:
        run = console.project_run(self._require("codex-0.171/p0-native-run"))
        self.assertEqual(run["mode"], "native")
        self.assertEqual(run["mode_label"], "观察模式")

    def test_failed_pack_is_aborted_not_success(self) -> None:
        run = console.project_run(self._require("codex-0.171/fault-timeout"))
        self.assertFalse(run["verified"])
        self.assertEqual(run["status"], "aborted")
        self.assertTrue(run["cases"])
        for item in run["cases"]:
            self.assertEqual(item["status"], STATUS_ABORTED)
        html = console_page.render_console(
            console.build_dataset([self._require("codex-0.171/fault-timeout")])
        )
        self.assertIn("无法验证", html)
        self.assertNotIn("运行成功", html)

    def test_pack_without_manifest_is_unverifiable(self) -> None:
        path = self._require("codex-pilot-wsl/fault-drop-parent-write")
        run = console.project_run(path)
        self.assertFalse(run["verified"])
        self.assertEqual(run["status"], "aborted")
        self.assertEqual(run["cases"], [])
        self.assertTrue(run["orphan_raw"])
        html = console_page.render_console(console.build_dataset([path]))
        self.assertIn("无法验证", html)


if __name__ == "__main__":
    unittest.main()
