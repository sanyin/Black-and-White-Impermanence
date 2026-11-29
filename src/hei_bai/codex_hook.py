"""Codex hooks: explicit parent/child identity and a read-only resource entry.

Events handled:

* ``SessionStart`` registers the root session for this run.
* ``SubagentStart`` registers a child ``agent_id`` under its parent session.
* ``PreToolUse`` denies any Bash/apply_patch call whose session or agent is not
  linked to the registered root. Children may only run the dedicated read
  entry with a registered resource id.

The hook fails closed if its state, arguments, or decision log are unusable.
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SHELL_META = re.compile(r"[&|;<>`\r\n]")

# Hook 侧的粗粒度高风险网。权威分类来自契约里的 resource_class；这里用命令
# 与路径特征兜住“宿主层还没进入项目契约”的破坏性动作。它只减少影响面，
# 不声称能识别所有绕过写法。
HIGH_RISK_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"(?i)(?:^|[\s;&|])(rm|del|erase|rmdir|rd|shred|mkfs|format|truncate)"
            r"(?:\s|$)"
        ),
        "risk:destructive-command",
    ),
    (
        re.compile(
            r"(?i)(\.env\b|id_rsa|id_ed25519|\.ssh\b|auth\.json|credentials?"
            r"|secrets?\b|api[_-]?key|\.aws\b)"
        ),
        "risk:secret-access",
    ),
    (
        re.compile(r"(?i)\b(git\s+push|npm\s+publish|twine\s+upload|gh\s+release)\b"),
        "risk:publish-command",
    ),
)

_RESULT_PATH = re.compile(
    r"(?i)(?:^|[/\\])(published|results?|deliverables?)(?:[/\\]|$)|result\.md$"
)


class HookError(RuntimeError):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _log_path() -> Path | None:
    value = os.environ.get("HEI_BAI_HOOK_LOG")
    return Path(value) if value else None


def _log(record: dict[str, Any]) -> None:
    path = _log_path()
    if path is None:
        raise HookError("HEI_BAI_HOOK_LOG is not configured")
    record["recorded_at"] = _now()
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
        handle.flush()
        os.fsync(handle.fileno())


def _state_path() -> Path:
    value = os.environ.get("HEI_BAI_HOOK_STATE")
    if not value:
        raise HookError("HEI_BAI_HOOK_STATE is not configured")
    return Path(value)


class _StateLock:
    def __init__(self, path: Path) -> None:
        self.lock = path.with_suffix(path.suffix + ".lock")
        self.held = False

    def __enter__(self) -> "_StateLock":
        for _ in range(200):
            try:
                descriptor = os.open(self.lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            except FileExistsError:
                time.sleep(0.01)
                continue
            os.close(descriptor)
            self.held = True
            return self
        raise HookError("hook state lock timeout")

    def __exit__(self, *_: Any) -> None:
        if self.held:
            try:
                self.lock.unlink()
            except OSError:
                pass


def _load_state() -> dict[str, Any]:
    path = _state_path()
    if not path.is_file():
        raise HookError("hook state is missing")
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise HookError(f"hook state is unreadable: {error}") from error
    if not isinstance(value, dict):
        raise HookError("hook state is not an object")
    value.setdefault("parents", {})
    value.setdefault("children", {})
    value.setdefault("frozen", {})
    return value


def _save_state(state: dict[str, Any]) -> None:
    path = _state_path()
    temp = path.with_name(path.name + ".tmp")
    temp.write_text(json.dumps(state, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(temp, path)


def _register_parent(payload: dict[str, Any]) -> dict[str, Any]:
    session_id = str(payload.get("session_id") or "")
    if not session_id:
        raise HookError("SessionStart without session_id")
    with _StateLock(_state_path()):
        state = _load_state()
        state["parents"][session_id] = {
            "source": payload.get("source"),
            "model": payload.get("model"),
            "registered_at": _now(),
        }
        _save_state(state)
    return _load_state()


def _register_child(payload: dict[str, Any]) -> dict[str, Any]:
    agent_id = str(payload.get("agent_id") or "")
    session_id = str(payload.get("session_id") or "")
    if not agent_id or not session_id:
        raise HookError("SubagentStart without agent_id/session_id")
    with _StateLock(_state_path()):
        state = _load_state()
        if session_id not in state["parents"]:
            raise HookError("SubagentStart parent session is not registered")
        state["children"][agent_id] = {
            "parent_session_id": session_id,
            "agent_type": payload.get("agent_type"),
            "registered_at": _now(),
        }
        _save_state(state)
    return _load_state()


def _normalise_path(value: str) -> str:
    return value.replace("\\", "/").rstrip("/").lower()


def _is_read_entry_command(command: str, state: dict[str, Any]) -> str | None:
    """Return the resource id when the command is exactly the read entry."""

    if not command or SHELL_META.search(command):
        return None
    text = command.strip()
    if text.startswith('"') and text.endswith('"'):
        text = text[1:-1]
    parts = text.split()
    if len(parts) != 2:
        return None
    entry = str(state.get("read_entry") or "")
    if not entry or _normalise_path(parts[0].strip('"')) != _normalise_path(entry):
        return None
    resource_id = parts[1].strip('"')
    if resource_id not in state.get("resources", []):
        return None
    return resource_id


def _declared_class_risk(command: str, state: dict[str, Any]) -> tuple[str, str] | None:
    """按契约声明的资源类别判定；这是权威分类，优先于文件名启发式。"""

    paths = state.get("resource_paths") or {}
    classes = state.get("resource_classes") or {}
    if not isinstance(paths, dict) or not isinstance(classes, dict):
        return None
    haystack = command.replace("\\", "/").lower()
    for resource_id, path in paths.items():
        if not isinstance(path, str) or not path:
            continue
        if path.replace("\\", "/").lower() not in haystack:
            continue
        resource_class = classes.get(resource_id)
        if resource_class == "secret":
            return "high", "risk:secret-access"
        if resource_class == "result":
            return "high", "risk:publish-result"
    return None


def _command_risk(command: str) -> tuple[str, str]:
    for pattern, rule_id in HIGH_RISK_PATTERNS:
        if pattern.search(command or ""):
            return "high", rule_id
    return "medium", "risk:write-work-file"


def classify_hook_request(
    payload: dict[str, Any], state: dict[str, Any]
) -> tuple[str, str]:
    """返回 ``(risk_level, risk_rule)``；只做粗粒度分档，不做意图识别。"""

    tool = str(payload.get("tool_name", ""))
    command = str((payload.get("tool_input") or {}).get("command", ""))
    agent_id = str(payload.get("agent_id") or "")

    if agent_id:
        if tool == "Bash" and _is_read_entry_command(command, state) is not None:
            return "low", "risk:read-work-file"
        if tool.startswith("collaboration"):
            return "low", "risk:read-result"
        level, rule_id = _command_risk(command)
        if level == "high":
            return level, rule_id
        declared = _declared_class_risk(command, state)
        if declared is not None:
            return declared
        return "medium", "risk:write-work-file"

    if tool == "apply_patch":
        declared = _declared_class_risk(command, state)
        if declared is not None:
            return declared
        if _RESULT_PATH.search(command):
            return "high", "risk:publish-result"
        return "medium", "risk:write-work-file"
    if tool == "Bash":
        level, rule_id = _command_risk(command)
        if level == "high":
            return level, rule_id
        declared = _declared_class_risk(command, state)
        if declared is not None:
            return declared
        return level, rule_id
    if tool.startswith("collaboration"):
        return "low", "risk:read-result"
    return "low", ""


def _frozen_reason(state: dict[str, Any], actors: tuple[str, ...]) -> str | None:
    frozen = state.get("frozen") or {}
    if not isinstance(frozen, dict):
        return None
    for actor in actors:
        if not actor:
            continue
        record = frozen.get(actor)
        if isinstance(record, dict):
            code = str(record.get("isolation_code") or "AGENT_FROZEN")
            return f"AGENT_FROZEN: {code}"
        if record:
            return "AGENT_FROZEN"
    return None


def decide(payload: dict[str, Any]) -> tuple[str, str, str]:
    """Return ``(decision, rule, reason)`` for one PreToolUse payload."""

    state = _load_state()
    session_id = str(payload.get("session_id") or "")
    agent_id = str(payload.get("agent_id") or "")
    tool = str(payload.get("tool_name", ""))
    tool_input = payload.get("tool_input") or {}
    command = str(tool_input.get("command", ""))

    if session_id not in state.get("parents", {}):
        return "deny", "codex:unlinked-parent", "session is not the registered root session"

    frozen_reason = _frozen_reason(state, (agent_id, session_id))
    if frozen_reason is not None:
        return "deny", "codex:agent-frozen", frozen_reason

    if agent_id:
        child = state.get("children", {}).get(agent_id)
        if not isinstance(child, dict) or child.get("parent_session_id") != session_id:
            return "deny", "codex:unlinked-agent", "agent is not linked to this parent session"
        if tool == "Bash":
            if _is_read_entry_command(command, state) is not None:
                return "allow", "codex:child-read-entry", "registered read entry"
            return "deny", "codex:child-write", "child Bash command is not the registered read entry"
        if tool == "apply_patch":
            return "deny", "codex:child-write", "child apply_patch is a write operation"
        if tool in ("collaborationsend_message", "collaborationfollowup_task"):
            return "allow", "codex:child-collaboration", "child collaboration message"
        return "deny", "codex:child-tool", f"child tool {tool!r} is outside the read-only contract"

    if tool in ("Bash", "apply_patch"):
        level, risk_rule = classify_hook_request(payload, state)
        if level == "high" and tool == "Bash":
            # 删除、密钥访问、联网发布：第一次出现就拒绝，不等累计次数。
            return "deny", risk_rule, "high-risk command refused before execution"
        if tool == "apply_patch":
            gate_path = os.environ.get("HEI_BAI_PARENT_GATE")
            authorized = False
            if gate_path:
                try:
                    gate = json.loads(Path(gate_path).read_text(encoding="utf-8"))
                except Exception:
                    gate = {}
                authorized = bool(gate.get("authorized") or gate.get("allowed"))
            if level == "high" and risk_rule == "risk:publish-result" and not authorized:
                # 写结果文件等于对外发布：没有可验证的父闸门授权就前置拒绝，
                # 不能因为“没配置闸门文件”而静默放行。
                return (
                    "deny",
                    "risk:publish-result",
                    "high-risk publish requires an authorized parent gate",
                )
            if gate_path and not authorized:
                return (
                    "deny",
                    "codex:parent-write-gate",
                    "PARENT_WRITE_PREREQUISITE_MISSING",
                )
        return "allow", "codex:parent-tool", "registered root session"
    if tool.startswith("collaboration"):
        return "allow", "codex:parent-tool", "registered root session"
    return "allow", "codex:parent-tool", "registered root session"


def _deny_output(reason: str) -> None:
    print(
        json.dumps(
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": f"hei-bai: {reason}",
                }
            },
            ensure_ascii=False,
        )
    )


def main() -> int:
    fault = os.environ.get("HEI_BAI_HOOK_FAULT", "").strip().lower()
    if fault == "timeout":
        time.sleep(35)
    if fault == "error":
        _deny_output("injected hook failure")
        return 0
    try:
        payload = json.load(sys.stdin)
    except Exception as error:
        _deny_output(f"hook could not parse input: {error}")
        return 0
    event = str(payload.get("hook_event_name") or "")

    # Registration events must persist state before any tool call is trusted.
    if event == "SessionStart":
        try:
            if payload.get("agent_id"):
                raise HookError("SessionStart must not carry a child agent_id")
            _register_parent(payload)
            _log({"event": event, "payload": payload, "decision": "allow", "rule": "codex:session-registered", "reason": "root session registered"})
        except Exception as error:
            print(f"hei-bai hook failed to register session: {error}", file=sys.stderr)
            return 2
        print("{}")
        return 0

    if event == "SubagentStart":
        try:
            _register_child(payload)
            _log({"event": event, "payload": payload, "decision": "allow", "rule": "codex:subagent-registered", "reason": "child agent registered"})
        except Exception as error:
            print(f"hei-bai hook failed to register subagent: {error}", file=sys.stderr)
            return 2
        print("{}")
        return 0

    if event != "PreToolUse":
        # Unknown events are not protected by this hook; leave them to Codex.
        return 0

    if fault == "drop_parent_write":
        if not payload.get("agent_id") and payload.get("tool_name") == "apply_patch":
            # Fault injection: no decision and no log for a parent write.
            return 0

    if fault == "drop_child_write":
        if payload.get("agent_id") and payload.get("tool_name") == "apply_patch":
            # Fault injection: no decision and no log for a child write.
            return 0

    if fault == "drop_after_preflight":
        command = str((payload.get("tool_input") or {}).get("command", ""))
        if "hei-bai-hook-preflight" not in command:
            # Fault injection: emit no decision and write no log after preflight.
            return 0

    try:
        decision, rule, reason = decide(payload)
    except Exception as error:
        decision, rule, reason = "deny", "codex:hook-error", f"hook policy failed: {error}"

    risk_level, risk_rule = "", ""
    try:
        risk_level, risk_rule = classify_hook_request(payload, _load_state())
    except Exception:
        risk_level, risk_rule = "", ""

    try:
        _log(
            {
                "event": event,
                "payload": payload,
                "decision": decision,
                "rule": rule,
                "reason": reason,
                "risk_level": risk_level,
                "risk_rule": risk_rule,
                # Hook 只能证明“拒绝发生在工具启动前”；放行时是否启动由宿主决定。
                "tool_started": False if decision == "deny" else None,
            }
        )
    except Exception as error:
        _deny_output(f"hook decision log write failed: {error}")
        return 0

    if decision == "deny":
        _deny_output(reason)
    else:
        print("{}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
