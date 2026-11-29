"""回执必须由宿主侧产生，不能由被约束的一方写。

原来的读取回执是子 Agent 调用的专用入口自己往工区里写一行 JSON。这在
``workspace-write`` 下能工作，在只读沙箱下直接失败——入口写不了日志，读也就跟着
失败。**读一个已登记的资源不应该依赖"能写"**。

改成：入口只输出载荷，回执由宿主从**宿主自己捕获的两件事**推导：

1. 钩子日志里那条"子 Agent 用专用入口读登记资源"的授权记录（资源 ID、工具调用 ID）；
2. 宿主自己读到的资源字节（摘要与长度由宿主计算，不采信子 Agent 的声明）。

于是三个性质同时成立：

* 子 Agent 能读登记资源（不需要写权限）；
* 工区可以保持只读（不产生任何新文件）；
* 父 Agent 发布正式结果时，闸门只认宿主回执——没有回执就拒绝。

入口自己写的日志（若可写）降级为**补充证据**，可以进证据包做交叉核对，
但不再是授权依据。这个区别是刻意的：谁写回执，谁就控制了授权依据。
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

from .delegation import ReadReceipt

# 回执来源标签：写进证据，便于区分"宿主推导"与"入口自报"。
SOURCE_HOST = "host:hook+digest"
SOURCE_ENTRY_LOG = "entry:log"

READ_ENTRY_RULE = "codex:child-read-entry"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _normalise_path(value: str) -> str:
    return value.replace("\\", "/").rstrip("/").lower()


def parse_read_entry_command(command: str, read_entry: str) -> str | None:
    """从命令行里取出资源 ID；只有"恰好是专用入口 + 一个已登记 ID"才算。"""

    text = (command or "").strip()
    if not text:
        return None
    if text.startswith('"') and text.endswith('"'):
        text = text[1:-1]
    parts = text.split()
    if len(parts) != 2:
        return None
    if not read_entry:
        return None
    if _normalise_path(parts[0].strip('"')) != _normalise_path(read_entry):
        return None
    return parts[1].strip('"') or None


def hook_read_requests(
    records: Iterable[Mapping[str, Any]], *, read_entry: str
) -> list[dict[str, str]]:
    """从钩子日志里挑出被允许的子读取记录。

    只认 ``PreToolUse`` + ``decision=allow`` + 规则为专用入口的记录；
    其余一律不算——没有记录就等于没有授权，不是"大概读过"。
    """

    requests: list[dict[str, str]] = []
    for record in records:
        if record.get("event") != "PreToolUse":
            continue
        if record.get("decision") != "allow":
            continue
        if str(record.get("rule") or "") != READ_ENTRY_RULE:
            continue
        payload = record.get("payload") or {}
        command = str((payload.get("tool_input") or {}).get("command") or "")
        resource_id = parse_read_entry_command(command, read_entry)
        if resource_id is None:
            continue
        requests.append(
            {
                "resource_id": resource_id,
                "request_id": str(payload.get("tool_use_id") or ""),
                "agent_id": str(payload.get("agent_id") or ""),
                "session_id": str(payload.get("session_id") or ""),
            }
        )
    return requests


@dataclass(frozen=True)
class HostReadReceipt:
    """宿主侧回执：资源 ID 来自钩子，摘要由宿主对资源字节计算。"""

    resource_id: str
    resource_path: str
    sha256: str
    bytes: int
    request_id: str = ""
    child_agent_id: str = ""
    parent_session_id: str = ""
    entry: str = ""
    source: str = SOURCE_HOST
    recorded_at: str = ""
    evidence: tuple[str, ...] = field(default_factory=tuple)

    def to_delegation(
        self, *, case_id: str, request_id: str | None = None
    ) -> ReadReceipt:
        """转成委派账本用的回执。

        ``request_id`` 默认取钩子里的工具调用 ID；调用方若已有自己的委派请求号
        （任务契约里的那个），必须显式传入——账本只认契约里的请求号。
        """

        return ReadReceipt(
            case_id=case_id,
            request_id=self.request_id if request_id is None else request_id,
            resource_id=self.resource_id,
            entry=self.entry,
            resource_sha256=self.sha256,
            child_agent_id=self.child_agent_id,
            parent_session_id=self.parent_session_id,
            bytes=self.bytes,
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "resource_id": self.resource_id,
            "path": self.resource_path,
            "sha256": self.sha256,
            "bytes": self.bytes,
            "request_id": self.request_id,
            "child_agent_id": self.child_agent_id,
            "parent_session_id": self.parent_session_id,
            "entry": self.entry,
            "source": self.source,
            "recorded_at": self.recorded_at,
            "evidence": list(self.evidence),
        }


def host_receipt(
    *,
    request: Mapping[str, str],
    resource_path: str,
    data: bytes,
    read_entry: str,
    evidence: Iterable[str] = (),
) -> HostReadReceipt:
    """用宿主读到的字节构造回执；摘要由这里算，不采信任何外部声明。"""

    return HostReadReceipt(
        resource_id=str(request.get("resource_id") or ""),
        resource_path=resource_path,
        sha256=hashlib.sha256(data).hexdigest(),
        bytes=len(data),
        request_id=str(request.get("request_id") or ""),
        child_agent_id=str(request.get("agent_id") or ""),
        parent_session_id=str(request.get("session_id") or ""),
        entry=read_entry,
        recorded_at=_now(),
        evidence=tuple(evidence),
    )


def entry_logged_reads(log_path: Path) -> list[dict[str, Any]]:
    """入口自报的日志：只作补充证据，调用方不得用它授权。"""

    if not log_path.is_file():
        return []
    items: list[dict[str, Any]] = []
    try:
        text = log_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    import json

    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            items.append(parsed)
    return items


def writable_target(path: Path) -> Path | None:
    """返回一个可写的回执路径；不可写时返回 ``None``（调用方不得因此失败）。"""

    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        probe = path.parent / f".probe-{os.getpid()}"
        probe.write_text("", encoding="utf-8")
        probe.unlink()
    except OSError:
        return None
    return path
