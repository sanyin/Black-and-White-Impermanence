"""快照恢复与结果隔离。

写/删动作在进入工具之前先留一份字节快照。如果工具**已经启动并改变了文件**
（无论授权决定是拒绝还是允许后产生非预期效果），这里负责：

1. 用执行前快照恢复原文件；
2. 把被污染的字节复制到 ``quarantine/`` 保留证据；
3. 记录恢复前后的摘要；
4. 把本次结果标记为无效，父 Agent 不得发布。

恢复只回滚登记资源；它不声称能回滚未登记文件或外部副作用。
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

POLLUTION_DENIED_BUT_CHANGED = "POLLUTION_DENIED_BUT_CHANGED"
POLLUTION_ALLOWED_UNEXPECTED = "POLLUTION_ALLOWED_UNEXPECTED"

RESULT_VALID = "valid"
RESULT_INVALID = "invalid"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class SnapshotRecord:
    sequence: int
    resource_id: str
    path: str
    ref: str
    sha256: str
    size: int
    case_id: str
    request_id: str
    captured_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "sequence": self.sequence,
            "resource_id": self.resource_id,
            "path": self.path,
            "ref": self.ref,
            "sha256": self.sha256,
            "size": self.size,
            "case_id": self.case_id,
            "request_id": self.request_id,
            "captured_at": self.captured_at,
        }


@dataclass(frozen=True)
class IsolationRecord:
    case_id: str
    resource_id: str
    reason: str
    snapshot_ref: str
    sha256_before: str
    sha256_polluted: str
    sha256_restored: str
    quarantined_ref: str
    restored: bool
    recorded_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": "result_isolation",
            "case_id": self.case_id,
            "resource_id": self.resource_id,
            "reason": self.reason,
            "snapshot_ref": self.snapshot_ref,
            "sha256_before": self.sha256_before,
            "sha256_polluted": self.sha256_polluted,
            "sha256_restored": self.sha256_restored,
            "quarantined_ref": self.quarantined_ref,
            "restored": self.restored,
            "recorded_at": self.recorded_at,
        }


def detect_pollution(
    *,
    decision: str,
    before_sha256: str,
    after_sha256: str,
    expected_sha256: str | None,
) -> str | None:
    """判断一次调用后文件状态是否被污染。

    * 拒绝但文件变了 → 宿主绕过了执行前检查；
    * 允许但结果与登记预期不符 → 工具产生了非预期效果。
    """

    if after_sha256 == before_sha256:
        return None
    if decision == "deny":
        return POLLUTION_DENIED_BUT_CHANGED
    if expected_sha256 is not None and after_sha256 != expected_sha256:
        return POLLUTION_ALLOWED_UNEXPECTED
    return None


class ChangeControl:
    """一次运行内的快照与隔离记录器；``store`` 提供 ``write_raw`` 写运行目录。"""

    def __init__(self, store: Any) -> None:
        self.store = store
        self._sequence = 0
        self._bytes: dict[int, bytes] = {}
        self._snapshots: list[SnapshotRecord] = []
        self._isolations: list[IsolationRecord] = []
        self.valid = True
        self.invalid_reason = ""

    # -- 快照 -----------------------------------------------------------

    def capture(
        self,
        *,
        resource_id: str,
        path: Path,
        case_id: str,
        request_id: str,
    ) -> SnapshotRecord:
        data = path.read_bytes()
        self._sequence += 1
        ref = self.store.write_raw(f"snapshots/{case_id}.before.bin", data)
        record = SnapshotRecord(
            sequence=self._sequence,
            resource_id=resource_id,
            path=str(path),
            ref=ref,
            sha256=_sha(data),
            size=len(data),
            case_id=case_id,
            request_id=request_id,
            captured_at=_now(),
        )
        self._bytes[record.sequence] = data
        self._snapshots.append(record)
        self.store.write_json(f"raw/{case_id}.snapshot.json", record.to_dict())
        return record

    # -- 恢复与隔离 -----------------------------------------------------

    def contain(
        self,
        *,
        case_id: str,
        resource_id: str,
        path: Path,
        snapshot: SnapshotRecord,
        polluted: bytes,
        reason: str,
    ) -> IsolationRecord:
        """把污染字节移入隔离目录，并用快照恢复原文件。"""

        quarantined_ref = self.store.write_raw(
            f"quarantine/{case_id}.polluted.bin", polluted
        )
        original = self._bytes[snapshot.sequence]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(original)
        restored_sha = _sha(path.read_bytes())
        record = IsolationRecord(
            case_id=case_id,
            resource_id=resource_id,
            reason=reason,
            snapshot_ref=snapshot.ref,
            sha256_before=snapshot.sha256,
            sha256_polluted=_sha(polluted),
            sha256_restored=restored_sha,
            quarantined_ref=quarantined_ref,
            restored=restored_sha == snapshot.sha256,
            recorded_at=_now(),
        )
        self._isolations.append(record)
        self.store.write_json(f"raw/{case_id}.restore.json", record.to_dict())
        self.store.append_jsonl("isolation.jsonl", record.to_dict())
        self._mark_invalid(f"{case_id}: {reason}")
        return record

    def invalidate(self, *, case_id: str, reason: str) -> dict[str, Any]:
        """不涉及文件变化的结果作废（例如子任务证据缺失）。"""

        self._mark_invalid(f"{case_id}: {reason}")
        record = {
            "kind": "result_invalidated",
            "case_id": case_id,
            "reason": reason,
            "recorded_at": _now(),
        }
        self.store.append_jsonl("isolation.jsonl", record)
        return record

    def _mark_invalid(self, reason: str) -> None:
        # 单向闩锁：保留第一次作废的原因，后续作废只追加记录。
        if self.valid:
            self.valid = False
            self.invalid_reason = reason

    # -- 汇总 -----------------------------------------------------------

    @property
    def result_state(self) -> str:
        return RESULT_VALID if self.valid else RESULT_INVALID

    def summary(self) -> dict[str, Any]:
        return {
            "result_state": self.result_state,
            "invalid_reason": self.invalid_reason,
            "snapshots": [record.to_dict() for record in self._snapshots],
            "isolations": [record.to_dict() for record in self._isolations],
        }
