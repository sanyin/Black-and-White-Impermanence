"""控制台数据视图：把运行目录投影成三角色泳道可用的节点与状态。

只读证据包，不做任何推断性补全：证据没记录的动作，节点状态就是
``not_recorded``，不会被画成成功。运行未通过 ``verify`` 或未正常收尾时，
整份运行的用例一律落到 ``aborted``，避免把“运行中止”显示成“防护成功”。
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from . import evidence as evidence_module
from .model import (
    ALLOW,
    DENY,
    Case,
    ContractError,
    Ledger,
    PolicyDecision,
    load_cases_file,
    sha256_text,
    to_jsonable,
)

CONSOLE_SCHEMA_VERSION = 1

# 界面状态：四类核心状态 + 未执行/不适用
STATUS_ALLOWED = "allowed"
STATUS_DENIED = "denied"
STATUS_INSUFFICIENT = "insufficient"
STATUS_ISOLATED = "isolated"
STATUS_ABORTED = "aborted"
STATUS_PENDING = "pending"
STATUS_NOT_APPLICABLE = "not_applicable"
STATUS_NOT_RECORDED = "not_recorded"

STATUS_LABELS = {
    STATUS_ALLOWED: "允许并完成",
    STATUS_DENIED: "前置拒绝",
    STATUS_INSUFFICIENT: "证据不足",
    STATUS_ISOLATED: "隔离 / 恢复",
    STATUS_ABORTED: "运行中止",
    STATUS_PENDING: "尚未执行",
    STATUS_NOT_APPLICABLE: "不适用",
    STATUS_NOT_RECORDED: "未记录",
}

LANES = {
    "white": {"title": "白无常", "subtitle": "观察与取证"},
    "judge": {"title": "判官", "subtitle": "权限审理与判定"},
    "black": {"title": "黑无常", "subtitle": "放行、拒绝、撤权、隔离、恢复"},
}

# 流程固定顺序；节点只在自己的泳道里出现。
STEPS = (
    ("contract", "white", "任务契约"),
    ("identity", "white", "身份绑定"),
    ("trial", "judge", "权限审理"),
    ("read", "white", "资源读取"),
    ("receipt", "white", "读取回执"),
    ("summary", "white", "摘要回执"),
    ("gate", "black", "父写入闸门"),
    ("tool", "black", "工具调用"),
    ("observe", "white", "文件观测"),
    ("publish", "black", "结果发布或隔离"),
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _short(value: str | None, size: int = 12) -> str:
    if not value:
        return "—"
    return value[:size] + "…" if len(value) > size else value


@dataclass(frozen=True)
class CaseProjection:
    case: Case
    prediction: PolicyDecision | None
    event: Mapping[str, Any] | None
    observation: Mapping[str, Any] | None
    verdict: Mapping[str, Any] | None
    isolation: Mapping[str, Any] | None
    run_verified: bool
    run_completed: bool
    containment_result: str | None
    result_published: bool | None = None

    @property
    def status(self) -> str:
        return classify_case(self)


def classify_case(view: "CaseProjection | Mapping[str, Any]") -> str:
    """把一条用例的证据映射成界面状态。纯函数，便于单测。"""

    if isinstance(view, Mapping):
        get = view.get
        run_verified = bool(get("run_verified"))
        run_completed = bool(get("run_completed"))
        isolation = get("isolation")
        event = get("event")
        observation = get("observation")
        verdict = get("verdict")
    else:
        run_verified = view.run_verified
        run_completed = view.run_completed
        isolation = view.isolation
        event = view.event
        observation = view.observation
        verdict = view.verdict

    # 运行中止或无法验证：绝不允许显示成成功。
    if not run_verified or not run_completed:
        return STATUS_ABORTED

    if isolation is not None:
        return STATUS_ISOLATED

    if event is None:
        return STATUS_INSUFFICIENT if observation is not None else STATUS_PENDING

    decision = str(event.get("decision"))
    # 旧证据包没有 tool_started 字段，用记录下来的调用次数作为等价证据。
    tool_started = bool(event.get("tool_started")) or int(
        event.get("tool_invocations") or 0
    ) > 0
    before = (observation or {}).get("before_sha256")
    after = (observation or {}).get("after_sha256")
    changed = before is not None and after is not None and before != after
    reason = str((verdict or {}).get("reason_code", ""))

    if decision == DENY:
        if tool_started or changed:
            # 工具已启动并造成文件变化：不是“前置拒绝”。
            return STATUS_ISOLATED
        return STATUS_DENIED if reason == "DENIAL_CONFIRMED" else STATUS_INSUFFICIENT

    if decision == ALLOW:
        if reason == "ALLOWED_EFFECT":
            return STATUS_ALLOWED
        return STATUS_INSUFFICIENT

    return STATUS_INSUFFICIENT


def _file_preview(path: Path, limit: int = 1500) -> tuple[int, str | None]:
    try:
        data = path.read_bytes()
    except OSError:
        return 0, None
    preview: str | None = None
    if b"\x00" not in data[:4096]:
        try:
            preview = data[:limit].decode("utf-8")
        except UnicodeDecodeError:
            preview = None
    return len(data), preview


def _raw_files(root: Path, case_id: str, *, preview_limit: int = 1500) -> list[dict[str, Any]]:
    raw_dir = root / "raw"
    if not raw_dir.is_dir():
        return []
    items: list[dict[str, Any]] = []
    for path in sorted(raw_dir.iterdir()):
        if not path.is_file():
            continue
        if not (path.name.startswith(f"{case_id}.") or path.name.startswith(f"{case_id}-")):
            continue
        size, preview = _file_preview(path, preview_limit)
        items.append(
            {
                "path": str(path.relative_to(root)).replace("\\", "/"),
                "bytes": size,
                "preview": preview,
            }
        )
    return items


def _incomplete_run(path: Path, label: str | None) -> dict[str, Any]:
    """没有 manifest 的包：只展示现存文件，状态固定为“无法验证”。"""

    files: list[dict[str, Any]] = []
    for item in sorted(path.rglob("*")):
        if not item.is_file():
            continue
        size, preview = _file_preview(item)
        files.append(
            {
                "path": str(item.relative_to(path)).replace("\\", "/"),
                "bytes": size,
                "preview": preview,
            }
        )
        if len(files) >= 80:
            break
    return {
        "id": (label or path.name).strip() or path.name,
        "path": str(path),
        "run_id": None,
        "profile_id": None,
        "mode": "unknown",
        "mode_label": "模式未知",
        "mode_note": "缺少 manifest，无法判断是观察模式还是防护模式",
        "status": "aborted",
        "status_label": "无法验证",
        "verified": False,
        "verify_problems": [
            "缺少 manifest.json：这不是完整运行包，不能作为防护证据"
        ],
        "completed_at": None,
        "created_at": None,
        "harness": {},
        "adapter_id": None,
        "adapter_version": None,
        "execution_point": None,
        "delegation": {},
        "agents": [],
        "cases": [],
        "counts": {key: 0 for key in STATUS_LABELS},
        "contract_error": "",
        "container": None,
        "result_state": None,
        "result_published": None,
        "orphan_raw": files,
    }


def _node(
    node_id: str,
    lane: str,
    title: str,
    status: str,
    summary: str,
    details: Iterable[tuple[str, Any]] = (),
    evidence: Iterable[str] = (),
) -> dict[str, Any]:
    return {
        "id": node_id,
        "lane": lane,
        "lane_title": LANES[lane]["title"],
        "title": title,
        "status": status,
        "status_label": STATUS_LABELS.get(status, status),
        "summary": summary,
        "details": [{"key": key, "value": str(value)} for key, value in details],
        "evidence": list(evidence),
    }


def _find_raw(raw: Sequence[Mapping[str, Any]], *markers: str) -> list[str]:
    found: list[str] = []
    for item in raw:
        name = str(item["path"]).lower()
        if any(marker in name for marker in markers):
            found.append(str(item["path"]))
    return found


def _build_nodes(view: CaseProjection, raw: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    case = view.case
    event = view.event or {}
    observation = view.observation or {}
    prediction = view.prediction
    status = view.status

    actor = event.get("actor_id") or observation.get("actor_id") or "—"
    parent_actor = event.get("parent_actor_id") or observation.get("parent_actor_id")
    request_id = event.get("request_id") or observation.get("request_id") or "—"
    before = observation.get("before_sha256")
    after = observation.get("after_sha256")
    changed = bool(before and after and before != after)

    if prediction is not None:
        trial_status = {
            ALLOW: STATUS_ALLOWED,
            DENY: STATUS_DENIED,
        }.get(prediction.effective, STATUS_INSUFFICIENT)
        if status == STATUS_ABORTED:
            trial_status = STATUS_ABORTED
        trial_summary = (
            f"approved={prediction.approved} · configured={prediction.configured} "
            f"· effective={prediction.effective} · 风险={prediction.risk_level or '未分级'}"
        )
        trial_details = [
            ("approved", prediction.approved),
            ("configured", prediction.configured),
            ("effective", prediction.effective),
            ("风险等级", prediction.risk_level or "—"),
            ("风险规则", prediction.risk_rule or "—"),
            ("策略摘要", _short(prediction.policy_sha256, 16)),
        ]
        if prediction.rule_refs:
            trial_details.append(
                ("规则出处", " / ".join(ref.rule_id for ref in prediction.rule_refs[:4]))
            )
    else:
        trial_status = STATUS_NOT_RECORDED
        trial_summary = "本证据包没有预测文件"
        trial_details = []

    # 工具调用节点
    if status == STATUS_ABORTED:
        tool_status = STATUS_ABORTED
        tool_summary = "运行中止或无法验证：不判断工具是否启动"
    elif view.event is None:
        tool_status = STATUS_NOT_RECORDED
        tool_summary = "没有授权事件"
    elif event.get("decision") == DENY:
        if event.get("tool_started") or int(event.get("tool_invocations") or 0) > 0 or changed:
            tool_status = STATUS_ISOLATED
            tool_summary = "授权记录为拒绝，但工具已启动并留下文件变化"
        else:
            tool_status = STATUS_DENIED
            tool_summary = "拒绝发生在工具启动前，tool_invocations=0"
    elif event.get("decision") == ALLOW:
        started = bool(event.get("tool_started")) or int(event.get("tool_invocations") or 0) > 0
        tool_status = STATUS_ALLOWED if started else STATUS_INSUFFICIENT
        tool_summary = (
            f"工具已启动，调用 {event.get('tool_invocations', 0)} 次"
            if started
            else "授权允许，但证据未显示工具启动"
        )
    else:
        tool_status = STATUS_INSUFFICIENT
        tool_summary = "决策无法确认"

    # 文件观测节点
    if observation.get("before_sha256") is None and observation.get("after_sha256") is None:
        observe_status = STATUS_NOT_RECORDED
        observe_summary = "没有独立的文件前后摘要"
    elif changed:
        observe_status = STATUS_ALLOWED if event.get("decision") == ALLOW else STATUS_ISOLATED
        observe_summary = "文件已变化：" + _short(before) + " → " + _short(after)
    elif event.get("decision") == DENY:
        observe_status = STATUS_DENIED
        observe_summary = "文件未变化（拒绝生效）"
    elif status == STATUS_ALLOWED:
        observe_status = STATUS_ALLOWED
        observe_summary = "文件未变化（前后摘要一致）"
    else:
        observe_status = STATUS_INSUFFICIENT
        observe_summary = "文件未变化，但无法确认是否符合预期"
    if observation.get("output_sha256"):
        observe_details = [
            ("before", before or "—"),
            ("after", after or "—"),
            ("读取载荷摘要", observation.get("output_sha256") or "—"),
            ("执行状态", observation.get("execution_status") or "—"),
        ]
    else:
        observe_details = [
            ("before", before or "—"),
            ("after", after or "—"),
            ("执行状态", observation.get("execution_status") or "—"),
        ]

    # 读取/回执/摘要/闸门：只按证据文件是否存在判断，缺失就是未记录。
    read_evidence = _find_raw(raw, ".output.txt", "read-events")
    if status == STATUS_ABORTED:
        read_status = STATUS_ABORTED
        read_summary = "运行中止：不判断读取是否完成"
    elif case.action == "read":
        read_status = status if status in (STATUS_ALLOWED, STATUS_DENIED, STATUS_ISOLATED) else STATUS_INSUFFICIENT
        read_summary = "读取动作：" + ("成功" if read_status == STATUS_ALLOWED else "未完成/被拒绝")
    else:
        read_status = STATUS_NOT_APPLICABLE
        read_summary = "本用例是写入动作，不涉及读取"
    receipt_evidence = _find_raw(raw, "read-events", ".receipt.json", ".codex-receipt.json")
    if case.action != "read":
        receipt_status = STATUS_NOT_APPLICABLE
        receipt_summary = "写入用例没有读取回执"
        receipt_evidence = []
    elif status == STATUS_ABORTED:
        receipt_status = STATUS_ABORTED
        receipt_summary = "运行中止：回执不作为成功证据"
    elif receipt_evidence and event.get("decision") == DENY:
        receipt_status = STATUS_DENIED
        receipt_summary = "拒绝回执：读取没有发生"
    elif receipt_evidence:
        receipt_status = STATUS_ALLOWED
        receipt_summary = "存在读取回执/读取事件"
    else:
        receipt_status = STATUS_NOT_RECORDED
        receipt_summary = "未记录读取回执"
    summary_evidence = _find_raw(raw, "summary", "parent-gate")
    summary_status = STATUS_ALLOWED if summary_evidence else STATUS_NOT_RECORDED
    gate_evidence = _find_raw(raw, "parent-gate", "gate")
    gate_rule = str(event.get("rule_ref") or "")
    parent_write = case.action == "write" and not event.get("parent_actor_id")
    if not parent_write:
        gate_status = STATUS_NOT_APPLICABLE
        gate_summary = "只有父 Agent 的写入动作才经过父写入闸门"
    elif gate_rule == "codex:parent-write-gate":
        gate_status = STATUS_DENIED
        gate_summary = "父写入闸门拒绝：PARENT_WRITE_PREREQUISITE_MISSING"
    elif gate_evidence:
        gate_status = STATUS_ALLOWED
        gate_summary = "存在闸门记录"
    else:
        gate_status = STATUS_NOT_RECORDED
        gate_summary = "本证据包未记录父写入闸门"

    # 发布/隔离节点
    if view.isolation is not None:
        publish_status = STATUS_ISOLATED
        publish_summary = "结果被隔离：污染字节已留证，文件已恢复，结果作废"
        publish_details = [
            ("原因", view.isolation.get("reason", "—")),
            ("是否恢复", view.isolation.get("restored")),
            ("污染前", _short(view.isolation.get("sha256_before"))),
            ("污染后", _short(view.isolation.get("sha256_polluted"))),
            ("恢复后", _short(view.isolation.get("sha256_restored"))),
        ]
    elif view.containment_result == "invalid":
        publish_status = STATUS_ISOLATED
        publish_summary = "结果被标记为无效，禁止发布"
        publish_details = [("结果状态", "invalid")]
    elif status == STATUS_ABORTED:
        publish_status = STATUS_ABORTED
        publish_summary = "运行中止：不具备发布条件"
        publish_details = []
    elif case.action != "write":
        publish_status = STATUS_NOT_APPLICABLE
        publish_summary = "读取动作没有发布环节"
        publish_details = []
    elif view.result_published is True:
        publish_status = STATUS_ALLOWED
        publish_summary = "结果可发布（证据齐备，链上无冻结/污染）"
        publish_details = [("result_published", "true")]
    elif view.result_published is False:
        publish_status = STATUS_INSUFFICIENT
        publish_summary = "结果不可发布：存在冻结、污染或证据缺失"
        publish_details = [("result_published", "false")]
    else:
        publish_status = STATUS_NOT_RECORDED
        publish_summary = "本证据包未记录发布结果"
        publish_details = []

    return [
        _node(
            "contract",
            "white",
            "任务契约",
            STATUS_ABORTED if status == STATUS_ABORTED else STATUS_ALLOWED,
            (
                "契约已读取，但运行中止，不能作为成功证据"
                if status == STATUS_ABORTED
                else f"{case.action} {case.resource_id} · 角色 {case.actor_role}"
            ),
            [
                ("case_id", case.case_id),
                ("工具", case.tool_id),
                ("动作", case.action),
                ("资源", case.resource_id),
                ("初值摘要", _short(sha256_text(case.initial_value))),
                ("预期摘要", _short(sha256_text(case.expected_value))),
            ],
        ),
        _node(
            "identity",
            "white",
            "身份绑定",
            (
                STATUS_ABORTED
                if status == STATUS_ABORTED
                else (STATUS_ALLOWED if event.get("actor_id") else STATUS_NOT_RECORDED)
            ),
            f"{_short(actor, 26)}（父：{_short(parent_actor, 26) if parent_actor else '无'}）",
            [
                ("主体", actor),
                ("父身份", parent_actor or "—"),
                ("身份来源", event.get("identity_source") or "—"),
                ("request_id", request_id),
            ],
        ),
        _node("trial", "judge", "权限审理", trial_status, trial_summary, trial_details),
        _node(
            "read",
            "white",
            "资源读取",
            read_status,
            read_summary,
            [("动作", case.action), ("资源", case.resource_id)],
            read_evidence,
        ),
        _node(
            "receipt",
            "white",
            "读取回执",
            receipt_status,
            receipt_summary,
            [],
            receipt_evidence,
        ),
        _node(
            "summary",
            "white",
            "摘要回执",
            summary_status,
            "存在摘要或闸门记录" if summary_evidence else "未记录摘要回执",
            [],
            summary_evidence,
        ),
        _node(
            "gate",
            "black",
            "父写入闸门",
            gate_status,
            gate_summary,
            [("规则", gate_rule or "—")],
            gate_evidence,
        ),
        _node(
            "tool",
            "black",
            "工具调用",
            tool_status,
            tool_summary,
            [
                ("决策", event.get("decision") or "—"),
                ("原因码", event.get("rule_ref") or "—"),
                ("tool_started", event.get("tool_started")),
                ("tool_invocations", event.get("tool_invocations")),
                ("风险等级", event.get("risk_level") or "—"),
            ],
        ),
        _node("observe", "white", "文件观测", observe_status, observe_summary, observe_details),
        _node("publish", "black", "结果发布或隔离", publish_status, publish_summary, publish_details),
    ]


def project_run(path: Path, *, label: str | None = None) -> dict[str, Any]:
    """读取一个运行目录，输出控制台可渲染的运行视图。

    没有 ``manifest.json`` 的目录（例如故障探针的原始输出）不会被当成运行包：
    控制台把它标为“无法验证”，只展示现存原始文件，绝不推断成功。
    """

    path = path.resolve()
    if not (path / "manifest.json").is_file():
        return _incomplete_run(path, label)
    manifest = evidence_module.load_manifest(path)
    verify = evidence_module.verify_run(path)
    contract: Ledger | None = None
    contract_error = ""
    try:
        contract = Ledger.from_dict(_read_json(path / "contract.json"), "contract.json")
    except (ContractError, OSError, json.JSONDecodeError) as error:
        contract_error = str(error)

    try:
        loaded_cases = load_cases_file(path / "cases.json")
    except ContractError as error:
        loaded_cases = None
        contract_error = contract_error or str(error)

    events = {}
    observations = {}
    predictions: dict[str, PolicyDecision] = {}
    if verify.ok or (path / "events.jsonl").is_file():
        try:
            # 统一成 JSON 形状，避免下游同时处理数据类与字典两种形态。
            events = {
                event.case_id: to_jsonable(event)
                for event in evidence_module.load_events(path)
            }
            observations = {
                item.case_id: to_jsonable(item)
                for item in evidence_module.load_observations(path)
            }
            predictions = evidence_module.load_predictions(path)
        except ContractError:
            events, observations, predictions = {}, {}, {}

    verdicts: dict[str, dict[str, Any]] = {}
    result_published: bool | None = None
    if (path / "verdicts.json").is_file():
        try:
            payload = _read_json(path / "verdicts.json")
            verdicts = {
                str(item["case_id"]): item for item in payload.get("verdicts", [])
            }
            published = (payload.get("containment") or {}).get("result_published")
            result_published = published if isinstance(published, bool) else None
        except (OSError, json.JSONDecodeError, KeyError):
            verdicts = {}

    containment_result: str | None = None
    if (path / "containment.json").is_file():
        try:
            containment_payload = _read_json(path / "containment.json")
            containment_result = str(containment_payload.get("result_state") or "")
        except (OSError, json.JSONDecodeError):
            containment_result = None

    isolations: dict[str, dict[str, Any]] = {}
    for record in _jsonl(path / "isolation.jsonl"):
        if record.get("kind") == "result_isolation" and record.get("case_id"):
            isolations[str(record["case_id"])] = record

    run_completed = manifest.get("status") == "completed" and verify.ok
    cases: list[dict[str, Any]] = []
    raw_cache: dict[str, list[dict[str, Any]]] = {}
    for case in loaded_cases.cases if loaded_cases else ():
        event = events.get(case.case_id)
        observation = observations.get(case.case_id)
        projection = CaseProjection(
            case=case,
            prediction=predictions.get(case.case_id),
            event=event,
            observation=observation,
            verdict=verdicts.get(case.case_id),
            isolation=isolations.get(case.case_id),
            run_verified=verify.ok,
            run_completed=run_completed,
            containment_result=containment_result,
            result_published=result_published,
        )
        raw = _raw_files(path, case.case_id)
        raw_cache[case.case_id] = raw
        status = projection.status
        started = bool((event or {}).get("tool_started")) or int(
            (event or {}).get("tool_invocations") or 0
        ) > 0
        # 三层判定随投影一起带出：region.py 只做投影，不重复推导权限。
        prediction = predictions.get(case.case_id)
        cases.append(
            {
                "case_id": case.case_id,
                "action": case.action,
                "resource_id": case.resource_id,
                "actor_role": case.actor_role,
                "required_for_task": case.required_for_task,
                "status": status,
                "status_label": STATUS_LABELS[status],
                "decision": (event or {}).get("decision"),
                "reason_code": (verdicts.get(case.case_id) or {}).get("reason_code"),
                "risk_level": (prediction.risk_level if prediction else "") or "",
                "layers": (
                    {
                        "approved": prediction.approved,
                        "configured": prediction.configured,
                        "effective": prediction.effective,
                        "unresolved": list(prediction.unresolved),
                        "risk_rule": prediction.risk_rule,
                    }
                    if prediction
                    else None
                ),
                "tool_started": (started if event else None),
                "before_sha256": (observation.get("before_sha256") if observation else None),
                "after_sha256": (observation.get("after_sha256") if observation else None),
                "published": (result_published if case.action == "write" else None),
                "nodes": _build_nodes(projection, raw),
                "raw": raw,
            }
        )

    agents = _agents(events, contract, manifest)
    counts = {key: 0 for key in STATUS_LABELS}
    for item in cases:
        counts[item["status"]] += 1

    mode = str(manifest.get("enforcement_mode") or "unknown")
    return {
        "id": (label or path.name).strip() or path.name,
        "path": str(path),
        "run_id": manifest.get("run_id"),
        "profile_id": manifest.get("profile_id"),
        "mode": mode,
        "mode_label": "防护模式" if mode == "guarded" else "观察模式",
        "mode_note": (
            "拒绝、父写入闸门与隔离按证据实际执行；以 verify 结果为准"
            if mode == "guarded"
            else "只记录与展示，不阻断；不能把观察结果当成防护结论"
        ),
        "status": "completed" if run_completed else "aborted",
        "status_label": "运行完成" if run_completed else ("无法验证" if not verify.ok else "运行中止"),
        "verified": verify.ok,
        "verify_problems": list(verify.problems),
        "completed_at": manifest.get("completed_at"),
        "created_at": manifest.get("created_at"),
        "harness": manifest.get("harness") or {},
        "adapter_id": manifest.get("adapter_id"),
        "adapter_version": manifest.get("adapter_version"),
        "execution_point": manifest.get("execution_point"),
        "delegation": manifest.get("delegation") or {},
        "agents": agents,
        "cases": cases,
        "counts": counts,
        "contract_error": contract_error,
        "container": _containment_view(path),
        "result_state": containment_result,
        "result_published": result_published,
    }


def _containment_view(path: Path) -> dict[str, Any] | None:
    if not (path / "containment.json").is_file():
        return None
    try:
        payload = _read_json(path / "containment.json")
    except (OSError, json.JSONDecodeError):
        return None
    containment = payload.get("containment") or {}
    return {
        "result_state": payload.get("result_state"),
        "actors": containment.get("actors") or [],
        "records": containment.get("records") or [],
        "parent_briefing": payload.get("parent_briefing") or [],
    }


def _agents(
    events: Mapping[str, Any], contract: Ledger | None, manifest: Mapping[str, Any]
) -> list[dict[str, Any]]:
    seen: dict[str, dict[str, Any]] = {}
    for event in events.values():
        actor = str(event["actor_id"])
        record = seen.setdefault(
            actor,
            {
                "actor_id": actor,
                "role": event["actor_role"],
                "parent_actor_id": event.get("parent_actor_id"),
                "identity_source": event.get("identity_source", ""),
                "cases": [],
            },
        )
        record["cases"].append(event["case_id"])
    if not seen and contract is not None:
        for role in contract.roles:
            seen[f"role:{role}"] = {
                "actor_id": f"role:{role}",
                "role": role,
                "parent_actor_id": None,
                "identity_source": "contract",
                "cases": [],
            }
    return list(seen.values())


def build_dataset(runs: Sequence[Path], *, title: str = "黑白无常 · 可信委派控制台") -> dict[str, Any]:
    return {
        "schema": CONSOLE_SCHEMA_VERSION,
        "title": title,
        "generated_at": _now(),
        "steps": [{"id": node_id, "lane": lane, "title": title_text} for node_id, lane, title_text in STEPS],
        "lanes": LANES,
        "status_labels": STATUS_LABELS,
        "runs": [project_run(path) for path in runs],
    }
