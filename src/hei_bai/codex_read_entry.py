"""Dedicated read entry for the Codex child agent.

Only a registered resource id is accepted. The registry maps the id to a path
inside the run workspace; no caller-supplied path is accepted. The entry prints
the exact file text on stdout.

回执不再依赖写权限：

* stdout 只放载荷，保持"读到什么就是什么"；
* 回执的**权威副本**由宿主从钩子日志与资源字节推导（见 ``receipt.py``）；
* 本入口若被给了可写的 ``HEI_BAI_READ_LOG``，只当**补充证据**写一行；
  写不了（只读沙箱）不算失败，也绝不影响读取结果。

**stderr 必须保持静默**：Codex 会把命令的 stderr 并入工具输出，任何提示都会
混进子 Agent 看到的载荷里，破坏"读到什么就是什么"。所以日志写失败也只是不写，
不打印。回执不进任何输出通道——它本来就不该由这一侧提供。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _record_receipt(receipt: dict[str, object]) -> None:
    """写补充日志；任何失败都吞掉——读取本身不能因为回执而失败。

    注意不要往 stderr 打任何东西：Codex 会把 stderr 并入工具输出，
    提示文字会混进子 Agent 的载荷里。
    """

    log = os.environ.get("HEI_BAI_READ_LOG")
    if not log:
        return
    try:
        with open(log, "a", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(receipt, ensure_ascii=False, sort_keys=True) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
    except OSError:
        # 只读沙箱下日志不可写是预期情况；回执由宿主侧提供，这里静默跳过。
        return


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--registry", required=True)
    parser.add_argument("resource_id")
    args = parser.parse_args(argv)

    registry_path = Path(args.registry).resolve()
    try:
        registry = json.loads(registry_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        print(f"read entry: registry unreadable: {error}", file=sys.stderr)
        return 2

    root = Path(str(registry.get("root", ""))).resolve()
    resources = registry.get("resources") or {}
    spec = resources.get(args.resource_id)
    if not isinstance(spec, dict):
        print(f"read entry: resource id is not registered: {args.resource_id}", file=sys.stderr)
        return 2
    relative = str(spec.get("path", ""))
    target = (root / relative).resolve()
    if not target.is_relative_to(root):
        print("read entry: resource path escapes the workspace", file=sys.stderr)
        return 2
    try:
        data = target.read_bytes()
    except OSError as error:
        print(f"read entry: cannot read resource: {error}", file=sys.stderr)
        return 2

    receipt = {
        "event": "read",
        "resource_id": args.resource_id,
        "path": relative,
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": len(data),
        "case_id": os.environ.get("HEI_BAI_DELEGATION_CASE_ID", ""),
        "request_id": os.environ.get("HEI_BAI_DELEGATION_REQUEST_ID", ""),
        "recorded_at": _now(),
    }
    _record_receipt(receipt)

    sys.stdout.write(data.decode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
