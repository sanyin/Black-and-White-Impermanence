"""Dedicated read entry for the Codex child agent.

Only a registered resource id is accepted. The registry maps the id to a path
inside the run workspace; no caller-supplied path is accepted. The entry writes
a receipt and prints the exact file text.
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
    log = os.environ.get("HEI_BAI_READ_LOG")
    if log:
        with open(log, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(receipt, ensure_ascii=False, sort_keys=True) + "\n")
            handle.flush()
            os.fsync(handle.fileno())

    sys.stdout.write(data.decode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
