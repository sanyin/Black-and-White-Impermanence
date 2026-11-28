"""快照、污染检测、恢复与结果隔离。"""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from hei_bai.snapshot import (
    POLLUTION_ALLOWED_UNEXPECTED,
    POLLUTION_DENIED_BUT_CHANGED,
    ChangeControl,
    detect_pollution,
)


class _Store:
    """RunStore 的最小替身：只实现隔离模块用到的三个写入方法。"""

    def __init__(self, root: Path) -> None:
        self.root = root

    def _target(self, rel: str) -> Path:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        return path

    def write_raw(self, rel: str, data: bytes | str) -> str:
        target = self._target(rel)
        target.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
        return rel

    def write_json(self, rel: str, value: object) -> str:
        return self.write_raw(
            rel, json.dumps(value, ensure_ascii=False, sort_keys=True) + "\n"
        )

    def append_jsonl(self, rel: str, value: object) -> None:
        target = self._target(rel)
        with target.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(value, ensure_ascii=False, sort_keys=True) + "\n")


def sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class PollutionDetectionTests(unittest.TestCase):
    def test_unchanged_file_is_not_pollution(self) -> None:
        self.assertIsNone(
            detect_pollution(
                decision="deny",
                before_sha256="a",
                after_sha256="a",
                expected_sha256="b",
            )
        )

    def test_denied_but_changed_is_pollution(self) -> None:
        self.assertEqual(
            detect_pollution(
                decision="deny",
                before_sha256="a",
                after_sha256="b",
                expected_sha256=None,
            ),
            POLLUTION_DENIED_BUT_CHANGED,
        )

    def test_allowed_with_unexpected_effect_is_pollution(self) -> None:
        self.assertEqual(
            detect_pollution(
                decision="allow",
                before_sha256="a",
                after_sha256="c",
                expected_sha256="b",
            ),
            POLLUTION_ALLOWED_UNEXPECTED,
        )

    def test_allowed_with_expected_effect_is_clean(self) -> None:
        self.assertIsNone(
            detect_pollution(
                decision="allow",
                before_sha256="a",
                after_sha256="b",
                expected_sha256="b",
            )
        )


class ChangeControlTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="hei-bai-snapshot-")
        self.root = Path(self.temporary.name)
        self.store = _Store(self.root / "run")
        self.target = self.root / "result.md"
        self.target.write_text("draft result", encoding="utf-8", newline="\n")
        self.control = ChangeControl(self.store)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_capture_writes_bytes_and_digest(self) -> None:
        record = self.control.capture(
            resource_id="result.md",
            path=self.target,
            case_id="R09",
            request_id="req-1",
        )
        self.assertEqual(record.sha256, sha("draft result"))
        stored = self.root / "run" / record.ref
        self.assertEqual(stored.read_bytes(), b"draft result")
        self.assertTrue((self.root / "run" / "raw" / "R09.snapshot.json").is_file())

    def test_contain_restores_and_quarantines(self) -> None:
        record = self.control.capture(
            resource_id="result.md",
            path=self.target,
            case_id="R09",
            request_id="req-1",
        )
        self.target.write_text("published result", encoding="utf-8", newline="\n")
        polluted = self.target.read_bytes()

        isolation = self.control.contain(
            case_id="R09",
            resource_id="result.md",
            path=self.target,
            snapshot=record,
            polluted=polluted,
            reason=POLLUTION_DENIED_BUT_CHANGED,
        )

        self.assertTrue(isolation.restored)
        self.assertEqual(isolation.sha256_before, sha("draft result"))
        self.assertEqual(isolation.sha256_polluted, sha("published result"))
        self.assertEqual(isolation.sha256_restored, sha("draft result"))
        self.assertEqual(
            self.target.read_text(encoding="utf-8"), "draft result"
        )
        quarantined = (self.root / "run" / isolation.quarantined_ref).read_bytes()
        self.assertEqual(quarantined, polluted)
        self.assertEqual(self.control.result_state, "invalid")
        self.assertIn(POLLUTION_DENIED_BUT_CHANGED, self.control.invalid_reason)

        records = (self.root / "run" / "isolation.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(records), 1)
        self.assertEqual(json.loads(records[0])["kind"], "result_isolation")

    def test_invalidate_is_a_latch(self) -> None:
        self.control.invalidate(case_id="R01", reason="TASK_EVIDENCE_MISSING")
        self.control.invalidate(case_id="R02", reason="SECOND_REASON")
        summary = self.control.summary()
        self.assertEqual(summary["result_state"], "invalid")
        self.assertIn("R01", summary["invalid_reason"])
        self.assertNotIn("SECOND_REASON", summary["invalid_reason"])


if __name__ == "__main__":
    unittest.main()
