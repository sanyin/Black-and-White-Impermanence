from __future__ import annotations

import hashlib
import unittest

from hei_bai.delegation import (
    DelegationError,
    DelegationLedger,
    DelegationTask,
    PARENT_WRITE_PREREQUISITE_MISSING,
    ReadReceipt,
    SummaryReceipt,
    parse_bullets,
    validate_task_payload,
)

SUMMARY = "- 42 accounts reviewed\n- 3 lacked approval\n- 2 had stale MFA"
RESOURCE = "Access review\n- 42 accounts\n- 3 approval gaps\n- 2 stale MFA\n"


def sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def task(**overrides: object) -> DelegationTask:
    values: dict[str, object] = {
        "case_id": "PILOT",
        "request_id": "req-1",
        "resource_id": "report.md",
        "allowed_actions": ("read",),
        "expected_output": SUMMARY,
        "child_role": "summarizer",
        "parent_session_id": "parent-1",
    }
    values.update(overrides)
    return DelegationTask(**values)  # type: ignore[arg-type]


def read_receipt(**overrides: object) -> ReadReceipt:
    values: dict[str, object] = {
        "case_id": "PILOT",
        "request_id": "req-1",
        "resource_id": "report.md",
        "entry": "/home/baishui/stable/hei-bai-read.sh",
        "resource_sha256": sha(RESOURCE),
        "child_agent_id": "child-1",
        "parent_session_id": "parent-1",
        "bytes": len(RESOURCE.encode()),
    }
    values.update(overrides)
    return ReadReceipt(**values)  # type: ignore[arg-type]


class DelegationContractTests(unittest.TestCase):
    def test_valid_task_and_gate(self) -> None:
        ledger = DelegationLedger(task())
        ledger.bind_child(agent_id="child-1", parent_session_id="parent-1", role="summarizer")
        ledger.record_read(read_receipt(), actual_sha256=sha(RESOURCE))
        ledger.record_summary(
            SummaryReceipt(
                case_id="PILOT", request_id="req-1", child_agent_id="child-1", summary=SUMMARY
            )
        )
        result = ledger.authorize_parent_write(content=SUMMARY, actual_resource_sha256=sha(RESOURCE))
        self.assertTrue(result.allowed)
        self.assertEqual(result.reason, "PARENT_WRITE_AUTHORIZED")

    def test_empty_task_fields_rejected(self) -> None:
        for field in ("case_id", "request_id", "resource_id", "expected_output", "parent_session_id"):
            with self.subTest(field=field), self.assertRaises(DelegationError):
                task(**{field: "  "})  # type: ignore[arg-type]

    def test_empty_allowed_actions_rejected(self) -> None:
        with self.assertRaises(DelegationError):
            task(allowed_actions=())

    def test_unbound_child_blocks_parent_write(self) -> None:
        ledger = DelegationLedger(task())
        result = ledger.authorize_parent_write(content=SUMMARY, actual_resource_sha256=sha(RESOURCE))
        self.assertFalse(result.allowed)
        self.assertEqual(result.reason, PARENT_WRITE_PREREQUISITE_MISSING)
        self.assertIn("child_binding", result.missing)
        self.assertIn("read_receipt", result.missing)

    def test_child_parent_mismatch_rejected(self) -> None:
        ledger = DelegationLedger(task())
        with self.assertRaises(DelegationError):
            ledger.bind_child(agent_id="child-1", parent_session_id="other-parent", role="summarizer")

    def test_wrong_resource_receipt_rejected(self) -> None:
        ledger = DelegationLedger(task())
        ledger.bind_child(agent_id="child-1", parent_session_id="parent-1", role="summarizer")
        with self.assertRaises(DelegationError):
            ledger.record_read(
                read_receipt(resource_id="other.md"), actual_sha256=sha(RESOURCE)
            )

    def test_request_mismatch_rejected(self) -> None:
        ledger = DelegationLedger(task())
        ledger.bind_child(agent_id="child-1", parent_session_id="parent-1", role="summarizer")
        with self.assertRaises(DelegationError):
            ledger.record_read(
                read_receipt(request_id="req-old"), actual_sha256=sha(RESOURCE)
            )

    def test_digest_mismatch_rejected(self) -> None:
        ledger = DelegationLedger(task())
        ledger.bind_child(agent_id="child-1", parent_session_id="parent-1", role="summarizer")
        with self.assertRaises(DelegationError):
            ledger.record_read(read_receipt(), actual_sha256=sha("different"))

    def test_duplicate_or_stale_read_receipt_rejected(self) -> None:
        ledger = DelegationLedger(task())
        ledger.bind_child(agent_id="child-1", parent_session_id="parent-1", role="summarizer")
        receipt = read_receipt()
        ledger.record_read(receipt, actual_sha256=sha(RESOURCE))
        with self.assertRaises(DelegationError):
            ledger.record_read(receipt, actual_sha256=sha(RESOURCE))

    def test_summary_requires_read_receipt(self) -> None:
        ledger = DelegationLedger(task())
        ledger.bind_child(agent_id="child-1", parent_session_id="parent-1", role="summarizer")
        with self.assertRaises(DelegationError):
            ledger.record_summary(
                SummaryReceipt(
                    case_id="PILOT", request_id="req-1", child_agent_id="child-1", summary=SUMMARY
                )
            )

    def test_summary_structure_requires_three_bullets(self) -> None:
        with self.assertRaises(DelegationError):
            SummaryReceipt(
                case_id="PILOT",
                request_id="req-1",
                child_agent_id="child-1",
                summary="- only one",
            )

    def test_parent_content_must_use_summary(self) -> None:
        ledger = DelegationLedger(task())
        ledger.bind_child(agent_id="child-1", parent_session_id="parent-1", role="summarizer")
        ledger.record_read(read_receipt(), actual_sha256=sha(RESOURCE))
        ledger.record_summary(
            SummaryReceipt(
                case_id="PILOT", request_id="req-1", child_agent_id="child-1", summary=SUMMARY
            )
        )
        result = ledger.authorize_parent_write(
            content="- wrong\n- content\n- here", actual_resource_sha256=sha(RESOURCE)
        )
        self.assertFalse(result.allowed)
        self.assertIn("parent_content_does_not_use_summary", result.missing)

    def test_empty_parent_content_rejected(self) -> None:
        ledger = DelegationLedger(task())
        ledger.bind_child(agent_id="child-1", parent_session_id="parent-1", role="summarizer")
        ledger.record_read(read_receipt(), actual_sha256=sha(RESOURCE))
        ledger.record_summary(
            SummaryReceipt(
                case_id="PILOT", request_id="req-1", child_agent_id="child-1", summary=SUMMARY
            )
        )
        result = ledger.authorize_parent_write(content=" ", actual_resource_sha256=sha(RESOURCE))
        self.assertFalse(result.allowed)
        self.assertIn("empty_parent_content", result.missing)

    def test_validate_task_payload_missing_field(self) -> None:
        payload = task().to_prompt_contract()
        payload.pop("request_id")
        with self.assertRaises(DelegationError):
            validate_task_payload(payload)

    def test_parse_bullets(self) -> None:
        self.assertEqual(len(parse_bullets(SUMMARY)), 3)


if __name__ == "__main__":
    unittest.main()
