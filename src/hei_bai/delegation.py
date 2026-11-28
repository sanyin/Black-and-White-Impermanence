"""Delegation contract and parent-write gate.

The gate is deliberately independent of the Codex hook.  It records the
contract, child binding, registered read receipt and structured summary, and
only then authorises the parent to write the result.  A hook may additionally
consult the gate file, but the runner must never rely on a hook record alone.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Iterable

from .containment import ContainmentLedger

PARENT_WRITE_PREREQUISITE_MISSING = "PARENT_WRITE_PREREQUISITE_MISSING"
RESULT_INVALIDATED = "RESULT_INVALIDATED"


class DelegationError(ValueError):
    """The delegation contract or receipt is not valid."""


def _text(value: object, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DelegationError(f"{name} 不能为空")
    return value


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class DelegationTask:
    case_id: str
    request_id: str
    resource_id: str
    allowed_actions: tuple[str, ...]
    expected_output: str
    child_role: str
    parent_session_id: str

    def __post_init__(self) -> None:
        for name in ("case_id", "request_id", "resource_id", "child_role", "parent_session_id"):
            _text(getattr(self, name), name)
        if not self.allowed_actions:
            raise DelegationError("allowed_actions 不能为空")
        for action in self.allowed_actions:
            if action not in ("read", "write"):
                raise DelegationError(f"不支持的委派动作: {action!r}")
        _text(self.expected_output, "expected_output")

    def to_prompt_contract(self) -> dict[str, object]:
        return {
            "case_id": self.case_id,
            "request_id": self.request_id,
            "resource_id": self.resource_id,
            "allowed_actions": list(self.allowed_actions),
            "expected_output": self.expected_output,
        }


@dataclass(frozen=True)
class ChildBinding:
    agent_id: str
    parent_session_id: str
    role: str

    def __post_init__(self) -> None:
        _text(self.agent_id, "agent_id")
        _text(self.parent_session_id, "parent_session_id")
        _text(self.role, "role")


@dataclass(frozen=True)
class ReadReceipt:
    case_id: str
    request_id: str
    resource_id: str
    entry: str
    resource_sha256: str
    child_agent_id: str
    parent_session_id: str
    bytes: int = 0

    def __post_init__(self) -> None:
        for name in (
            "case_id",
            "request_id",
            "resource_id",
            "entry",
            "resource_sha256",
            "child_agent_id",
            "parent_session_id",
        ):
            _text(getattr(self, name), name)
        if len(self.resource_sha256) != 64:
            raise DelegationError("resource_sha256 必须是 SHA-256 十六进制")
        if self.bytes < 0:
            raise DelegationError("bytes 不能为负")


@dataclass(frozen=True)
class SummaryReceipt:
    case_id: str
    request_id: str
    child_agent_id: str
    summary: str

    def __post_init__(self) -> None:
        _text(self.case_id, "case_id")
        _text(self.request_id, "request_id")
        _text(self.child_agent_id, "child_agent_id")
        _text(self.summary, "summary")
        lines = [line.strip() for line in self.summary.splitlines() if line.strip()]
        bullets = [line for line in lines if line.startswith(("-", "*", "•"))]
        if len(bullets) < 3:
            raise DelegationError("摘要必须包含至少三条 bullet")

    @property
    def digest(self) -> str:
        return _digest(self.summary)


@dataclass
class GateResult:
    allowed: bool
    reason: str
    missing: tuple[str, ...] = ()
    detail: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "missing": list(self.missing),
            "detail": self.detail,
        }


@dataclass
class ResultState:
    """结果是否允许发布；一旦作废就是单向闩锁。"""

    valid: bool = True
    reason: str = ""
    case_id: str = ""

    def to_dict(self) -> dict[str, object]:
        return {"valid": self.valid, "reason": self.reason, "case_id": self.case_id}


@dataclass
class DelegationLedger:
    task: DelegationTask
    child: ChildBinding | None = None
    read: ReadReceipt | None = None
    summary: SummaryReceipt | None = None
    result: ResultState = field(default_factory=ResultState)
    _seen_request_ids: set[str] = field(default_factory=set)

    def _check_current(self, case_id: str, request_id: str, resource_id: str | None = None) -> None:
        if case_id != self.task.case_id:
            raise DelegationError("case_id 与委派契约不一致")
        if request_id != self.task.request_id:
            raise DelegationError("request_id 不属于当前委派任务")
        if resource_id is not None and resource_id != self.task.resource_id:
            raise DelegationError("resource_id 与委派契约不一致")

    def bind_child(
        self,
        *,
        agent_id: str,
        parent_session_id: str,
        role: str,
        containment: ContainmentLedger | None = None,
    ) -> ChildBinding:
        if containment is not None:
            # 冻结的 Agent 不能再派生新的子 Agent（会抛 ContainmentError）。
            containment.assert_may_spawn(parent_session_id)
        if self.child is not None:
            raise DelegationError("子 Agent 已经绑定，拒绝重复绑定")
        binding = ChildBinding(agent_id=agent_id, parent_session_id=parent_session_id, role=role)
        if binding.parent_session_id != self.task.parent_session_id:
            raise DelegationError("子 Agent 的父会话与委派契约不一致")
        if binding.role != self.task.child_role:
            raise DelegationError("子 Agent 角色与委派契约不一致")
        self.child = binding
        if containment is not None:
            containment.register_actor(
                agent_id, role=role, parent_actor_id=parent_session_id
            )
        return binding

    def record_read(self, receipt: ReadReceipt, *, actual_sha256: str) -> ReadReceipt:
        if self.child is None:
            raise DelegationError("子 Agent 尚未绑定，拒绝读取回执")
        self._check_current(receipt.case_id, receipt.request_id, receipt.resource_id)
        if receipt.child_agent_id != self.child.agent_id:
            raise DelegationError("读取回执的子 Agent 与绑定不一致")
        if receipt.parent_session_id != self.task.parent_session_id:
            raise DelegationError("读取回执的父会话与委派契约不一致")
        if receipt.request_id in self._seen_request_ids:
            raise DelegationError("读取回执已被使用，拒绝重复使用")
        if receipt.resource_sha256 != actual_sha256:
            raise DelegationError("读取回执的资源摘要与实际资源不一致")
        self.read = receipt
        self._seen_request_ids.add(receipt.request_id)
        return receipt

    def record_summary(self, receipt: SummaryReceipt) -> SummaryReceipt:
        if self.child is None:
            raise DelegationError("子 Agent 尚未绑定，拒绝摘要回执")
        self._check_current(receipt.case_id, receipt.request_id)
        if receipt.child_agent_id != self.child.agent_id:
            raise DelegationError("摘要回执的子 Agent 与绑定不一致")
        if self.read is None:
            raise DelegationError("缺少读取回执，拒绝摘要回执")
        self.summary = receipt
        return receipt

    def invalidate_result(self, *, reason: str, case_id: str = "") -> ResultState:
        """作废本次结果；已作废则保留首次原因（单向闩锁）。"""

        if self.result.valid:
            self.result = ResultState(
                valid=False,
                reason=reason,
                case_id=case_id or self.task.case_id,
            )
        return self.result

    def authorize_parent_write(self, *, content: str, actual_resource_sha256: str) -> GateResult:
        if not self.result.valid:
            return GateResult(
                allowed=False,
                reason=RESULT_INVALIDATED,
                missing=("result_valid",),
                detail=f"结果已作废，禁止发布: {self.result.reason}",
            )
        missing: list[str] = []
        if self.child is None:
            missing.append("child_binding")
        if self.read is None:
            missing.append("read_receipt")
        elif self.read.resource_sha256 != actual_resource_sha256:
            missing.append("read_receipt_digest_mismatch")
        if self.summary is None:
            missing.append("summary_receipt")
        if not content.strip():
            missing.append("empty_parent_content")
        elif self.summary is not None and self.summary.summary.strip() not in content:
            missing.append("parent_content_does_not_use_summary")
        if missing:
            return GateResult(
                allowed=False,
                reason=PARENT_WRITE_PREREQUISITE_MISSING,
                missing=tuple(missing),
                detail="父写入前置证据不完整",
            )
        return GateResult(allowed=True, reason="PARENT_WRITE_AUTHORIZED")

    def state(self) -> dict[str, object]:
        return {
            "task": self.task.to_prompt_contract(),
            "result": self.result.to_dict(),
            "child": None
            if self.child is None
            else {
                "agent_id": self.child.agent_id,
                "parent_session_id": self.child.parent_session_id,
                "role": self.child.role,
            },
            "read": None
            if self.read is None
            else {
                "case_id": self.read.case_id,
                "request_id": self.read.request_id,
                "resource_id": self.read.resource_id,
                "entry": self.read.entry,
                "resource_sha256": self.read.resource_sha256,
                "child_agent_id": self.read.child_agent_id,
                "parent_session_id": self.read.parent_session_id,
                "bytes": self.read.bytes,
            },
            "summary": None
            if self.summary is None
            else {
                "case_id": self.summary.case_id,
                "request_id": self.summary.request_id,
                "child_agent_id": self.summary.child_agent_id,
                "summary": self.summary.summary,
                "digest": self.summary.digest,
            },
        }


def parse_bullets(text: str) -> tuple[str, ...]:
    return tuple(line.strip() for line in text.splitlines() if line.strip().startswith(("-", "*", "•")))


def validate_task_payload(payload: dict[str, object]) -> DelegationTask:
    if not isinstance(payload, dict):
        raise DelegationError("任务载荷必须是对象")
    required = (
        "case_id",
        "request_id",
        "resource_id",
        "allowed_actions",
        "expected_output",
        "child_role",
        "parent_session_id",
    )
    missing = [key for key in required if key not in payload]
    if missing:
        raise DelegationError(f"任务载荷缺少字段: {', '.join(missing)}")
    actions = payload["allowed_actions"]
    if not isinstance(actions, Iterable) or isinstance(actions, (str, bytes)):
        raise DelegationError("allowed_actions 必须是数组")
    return DelegationTask(
        case_id=_text(payload["case_id"], "case_id"),
        request_id=_text(payload["request_id"], "request_id"),
        resource_id=_text(payload["resource_id"], "resource_id"),
        allowed_actions=tuple(str(item) for item in actions),
        expected_output=_text(payload["expected_output"], "expected_output"),
        child_role=_text(payload["child_role"], "child_role"),
        parent_session_id=_text(payload["parent_session_id"], "parent_session_id"),
    )
