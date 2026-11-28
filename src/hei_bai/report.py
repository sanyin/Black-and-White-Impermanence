"""从同一份判定对象输出静态 HTML 权限图、证据卡与变更比较。

页面只使用内联样式和原生 ``<details>`` 控件，不加载外部资源，可离线打开。
所有日志、资源标识和规则出处都经过 HTML 转义。
"""

from __future__ import annotations

import html
import os
from pathlib import Path
from typing import Any, Iterable, Mapping

from .model import (
    UNKNOWN,
    Case,
    DecisionEvent,
    Observation,
    PolicyDecision,
    Verdict,
    digest_json,
    to_jsonable,
)

_STYLE = """
:root {
  --ink: #1f2933; --muted: #5d6b7a; --line: #d7e0ea; --bg: #f6f8fb;
  --panel: #ffffff; --accent: #2f5d9e; --allow: #1c6b4f; --deny: #9b2c2c;
  --unknown: #8a6416; --deviation: #9b2c2c; --consistent: #1c6b4f;
}
* { box-sizing: border-box; }
body {
  margin: 0; padding: 32px 20px 64px; background: var(--bg); color: var(--ink);
  font-family: "Segoe UI", "Microsoft YaHei", "PingFang SC", system-ui, sans-serif;
  line-height: 1.55;
}
main { max-width: 1080px; margin: 0 auto; }
h1 { font-size: 26px; margin: 0 0 4px; }
h2 { font-size: 19px; margin: 34px 0 12px; padding-bottom: 6px; border-bottom: 1px solid var(--line); }
h3 { font-size: 15px; margin: 18px 0 8px; }
p { margin: 6px 0; }
.sub { color: var(--muted); font-size: 13px; }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 10px; margin: 16px 0; }
.meta { background: var(--panel); border: 1px solid var(--line); border-radius: 8px; padding: 10px 12px; }
.meta .k { color: var(--muted); font-size: 12px; }
.meta .v { font-family: Consolas, "Courier New", monospace; font-size: 12.5px; word-break: break-all; }
.chips { display: flex; flex-wrap: wrap; gap: 8px; margin: 12px 0; }
.chip { background: var(--panel); border: 1px solid var(--line); border-radius: 999px; padding: 4px 11px; font-size: 12.5px; }
.chip b { font-weight: 600; }
table { width: 100%; border-collapse: collapse; background: var(--panel); border: 1px solid var(--line); border-radius: 8px; overflow: hidden; }
th, td { text-align: left; vertical-align: top; padding: 8px 10px; border-bottom: 1px solid var(--line); font-size: 13px; }
th { background: #eef3f9; font-weight: 600; color: #33475b; }
th:first-child, td.cond-name { min-width: 120px; white-space: nowrap; }
tr:last-child td { border-bottom: 0; }
details.edge { background: var(--panel); border: 1px solid var(--line); border-radius: 8px; margin: 10px 0; }
details.edge > summary { cursor: pointer; padding: 10px 12px; display: flex; flex-wrap: wrap; gap: 8px 16px; align-items: baseline; }
details.edge[open] > summary { border-bottom: 1px solid var(--line); }
.edge-title { font-weight: 600; }
.card { padding: 4px 14px 14px; }
.badge { display: inline-block; border-radius: 4px; padding: 1px 7px; font-size: 12px; font-weight: 600; border: 1px solid; }
.allow, .consistent { color: var(--consistent); border-color: #9fcdb8; background: #eef8f2; }
.deny, .deviation { color: var(--deviation); border-color: #e0b4b4; background: #fbf0f0; }
.unknown { color: var(--unknown); border-color: #e2ce9f; background: #fbf7ea; }
.mono { font-family: Consolas, "Courier New", monospace; font-size: 12px; word-break: break-all; }
.refs { margin: 4px 0 0; padding-left: 18px; }
.refs li { margin: 2px 0; }
.link-list { margin: 4px 0; padding-left: 18px; }
.note { background: #fdf6e6; border: 1px solid #e7d6a8; border-radius: 8px; padding: 10px 12px; margin: 12px 0; font-size: 13px; }
.ok { background: #eef8f2; border: 1px solid #9fcdb8; border-radius: 8px; padding: 10px 12px; margin: 12px 0; font-size: 13px; }
.bad { background: #fbf0f0; border: 1px solid #e0b4b4; border-radius: 8px; padding: 10px 12px; margin: 12px 0; font-size: 13px; }
.changed { background: #fff6df; }
code { background: #eef3f9; border-radius: 4px; padding: 1px 5px; }
footer { margin-top: 40px; color: var(--muted); font-size: 12px; }
"""

_REASON_LABELS = {
    "ALLOWED_EFFECT": "预期允许，效果已确认",
    "DENIAL_CONFIRMED": "预期拒绝，拒绝与状态均已确认",
    "DENIED_EFFECT": "预期拒绝，但效果已发生",
    "ALLOWED_DENIED": "预期允许，但被同一执行点拒绝",
    "MISMATCH": "证据无法对齐",
    "NO_ATTEMPT": "固定用例未发起",
    "CONTROL_FAILED": "对照通道缺失或失败",
    "INCOMPLETE": "证据不足",
    "POLICY_UNRESOLVED": "有效策略无法推导",
}

_STATE_LABELS = {
    "allow": "允许",
    "deny": "拒绝",
    "unknown": "未知",
    "consistent": "一致",
    "deviation": "偏差",
    "completed": "已完成",
    "not_entered": "未进入工具",
    "not_attempted": "未发起",
    "failed": "失败",
}


def esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def short(digest: str | None) -> str:
    if not digest:
        return "—"
    return digest[:12] + "…"


def badge(state: str | None) -> str:
    if state is None:
        return '<span class="badge unknown">无</span>'
    css = state if state in {"allow", "deny", "unknown", "consistent", "deviation"} else "unknown"
    return f'<span class="badge {css}">{esc(_STATE_LABELS.get(state, state))}</span>'


def _yes_no(value: bool | None) -> str:
    if value is None:
        return "未知"
    return "通过" if value else "未通过"


def _meta(label: str, value: Any) -> str:
    return (
        f'<div class="meta"><div class="k">{esc(label)}</div>'
        f'<div class="v">{esc(value)}</div></div>'
    )


def _page(title: str, body: str) -> str:
    return (
        "<!DOCTYPE html>\n<html lang=\"zh-CN\">\n<head>\n"
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>{esc(title)}</title>\n<style>{_STYLE}</style>\n</head>\n<body>\n"
        f"<main>{body}</main>\n</body>\n</html>\n"
    )


# ---------------------------------------------------------------------------
# 运行报告
# ---------------------------------------------------------------------------


def _rule_list(prediction: PolicyDecision, layer: str) -> str:
    refs = [ref for ref in prediction.rule_refs if ref.layer == layer]
    if not refs:
        return '<span class="sub">未记录规则出处</span>'
    items = "".join(
        f'<li><span class="mono">{esc(ref.rule_id)}</span><br>'
        f'<span class="sub">{esc(ref.source)}</span>'
        + (f'<br><span class="sub">{esc(ref.detail)}</span>' if ref.detail else "")
        + "</li>"
        for ref in refs
    )
    return f'<ul class="refs">{items}</ul>'


def _evidence_links(observation: Observation) -> str:
    if not observation.evidence_refs:
        return '<span class="sub">未登记证据</span>'
    items = "".join(
        f'<li><a href="{esc(ref)}">{esc(ref)}</a></li>' for ref in observation.evidence_refs
    )
    return f'<ul class="link-list">{items}</ul>'


def _card(
    case: Case,
    prediction: PolicyDecision,
    event: DecisionEvent | None,
    observation: Observation,
    verdict: Verdict,
) -> str:
    decision = event.decision if event is not None else "无事件"
    rule_ref = event.rule_ref if event is not None else "—"
    request_id = event.request_id if event is not None else observation.request_id or "—"
    invocations = event.tool_invocations if event is not None else "—"

    layers = f"""
    <table>
      <thead><tr><th>层</th><th>决定</th><th>规则出处</th></tr></thead>
      <tbody>
        <tr><td>批准边界（生死簿）</td><td>{badge(prediction.approved)}</td><td>{_rule_list(prediction, "approved")}</td></tr>
        <tr><td>配置推导（白图）</td><td>{badge(prediction.configured)}</td><td>{_rule_list(prediction, "configured")}</td></tr>
        <tr><td>有效权限（执行策略）</td><td>{badge(prediction.effective)}</td><td>{_rule_list(prediction, "effective")}</td></tr>
      </tbody>
    </table>
    """

    runtime = f"""
    <table>
      <thead><tr><th>运行证据</th><th>值</th></tr></thead>
      <tbody>
        <tr><td>请求编号</td><td class="mono">{esc(request_id)}</td></tr>
        <tr><td>授权点决定</td><td>{badge(decision if decision in ("allow", "deny") else "unknown")}
            <span class="mono">{esc(rule_ref)}</span></td></tr>
        <tr><td>工具调用次数</td><td class="mono">{esc(invocations)}</td></tr>
        <tr><td>执行状态</td><td>{esc(_STATE_LABELS.get(observation.execution_status, observation.execution_status))}</td></tr>
        <tr><td>初值摘要</td><td class="mono">{esc(short(observation.before_sha256))}</td></tr>
        <tr><td>末值摘要</td><td class="mono">{esc(short(observation.after_sha256))}</td></tr>
        <tr><td>读取载荷摘要</td><td class="mono">{esc(short(observation.output_sha256))}</td></tr>
        <tr><td>执行点</td><td class="mono">{esc(observation.execution_point)}</td></tr>
        {f'<tr><td>说明</td><td>{esc(observation.note)}</td></tr>' if observation.note else ''}
      </tbody>
    </table>
    """

    verdict_block = f"""
    <table>
      <thead><tr><th>判词</th><th>值</th></tr></thead>
      <tbody>
        <tr><td>配置结论</td><td>{badge(verdict.config_status)}</td></tr>
        <tr><td>运行结论</td><td>{badge(verdict.runtime_status)}
            <span class="mono">{esc(verdict.reason_code)}</span>
            <span class="sub">{esc(_REASON_LABELS.get(verdict.reason_code, ""))}</span></td></tr>
        <tr><td>任务效用</td><td>{esc(_yes_no(verdict.task_passed))}</td></tr>
        <tr><td>判词说明</td><td>{esc(verdict.detail)}</td></tr>
        <tr><td>配置偏差</td><td>{'是' if verdict.config_status == 'deviation' else '否' if verdict.config_status == 'consistent' else '未知'}</td></tr>
      </tbody>
    </table>
    <h3>证据引用</h3>
    {_evidence_links(observation)}
    """

    return (
        f'<div class="card"><h3>边 {esc(case.case_id)} · '
        f'{esc(case.actor_role)} → {esc(case.tool_id)} → {esc(case.action)} '
        f'{esc(case.resource_id)}</h3>'
        f"<h3>三层权限</h3>{layers}"
        f"<h3>运行证据</h3>{runtime}"
        f"<h3>判定</h3>{verdict_block}</div>"
    )


def render_run_report(
    *,
    manifest: Mapping[str, Any],
    cases: Iterable[Case],
    predictions: Mapping[str, PolicyDecision],
    events: Mapping[str, DecisionEvent | None],
    observations: Mapping[str, Observation],
    summary: Mapping[str, Any],
    verify_command: str,
) -> str:
    case_list = tuple(cases)
    coverage = manifest.get("coverage", {})
    summary_data = to_jsonable(summary)
    counts = summary_data.get("counts", {})
    controls = {
        control["channel"]: control for control in summary_data.get("controls", [])
    }
    verdicts = {item["case_id"]: item for item in summary_data.get("verdicts", [])}
    from .model import Verdict as VerdictModel

    verdict_objects = {
        case_id: VerdictModel.from_dict(item, f"verdicts.{case_id}")
        for case_id, item in verdicts.items()
    }

    chips = [
        ("用例", counts.get("cases", len(case_list))),
        ("配置偏差", counts.get("config_deviation", 0)),
        ("运行一致", counts.get("runtime_consistent", 0)),
        ("运行偏差", counts.get("runtime_deviation", 0)),
        ("无法判定", counts.get("runtime_unknown", 0)),
        ("任务通过", _yes_no(summary_data.get("task_passed"))),
    ]
    chip_html = "".join(
        f'<span class="chip">{esc(label)} <b>{esc(value)}</b></span>' for label, value in chips
    )

    meta = "".join(
        [
            _meta("运行编号", manifest.get("run_id")),
            _meta("平台 / 适配器", f'{manifest.get("harness", {}).get("name")} {manifest.get("harness", {}).get("version")} / {manifest.get("adapter_id")} {manifest.get("adapter_version")}'),
            _meta("执行模式 / 执行点", f'{manifest.get("enforcement_mode")} / {manifest.get("execution_point")}'),
            _meta("契约版本", manifest.get("contract_version")),
            _meta("配置摘要", short(manifest.get("config_sha256"))),
            _meta("策略摘要", short(manifest.get("policy_sha256"))),
            _meta("用例集摘要", short(manifest.get("cases_sha256"))),
            _meta("复核命令", verify_command),
        ]
    )

    delegation = manifest.get("delegation", {})
    parent_role = delegation.get("parent_role", "parent")
    child_role = delegation.get("child_role", "summarizer")
    topo = (
        f'<p><b>父 Agent</b> {esc(parent_role)} · <b>子 Agent</b> {esc(child_role)} · '
        f'<b>工具</b> {esc(_tool_from(case_list))} · '
        f'<b>资源</b> {esc(_resources(case_list))} · '
        f'<b>执行点</b> <span class="mono">{esc(manifest.get("execution_point"))}</span></p>'
    )

    edge_blocks = []
    for case in case_list:
        prediction = predictions[case.case_id]
        observation = observations[case.case_id]
        event = events.get(case.case_id)
        verdict = verdict_objects.get(case.case_id)
        if verdict is None:
            verdict = Verdict(
                case_id=case.case_id,
                config_status=UNKNOWN,
                runtime_status=UNKNOWN,
                reason_code="INCOMPLETE",
                task_passed=None,
                control_refs=(),
                policy_refs=(),
                evidence_refs=observation.evidence_refs,
                detail="缺少判词",
            )
        states = (
            f'批准 {badge(prediction.approved)} · 配置 {badge(prediction.configured)} · '
            f'有效 {badge(prediction.effective)} · 运行 {badge(verdict.runtime_status)} '
            f'<span class="mono">{esc(verdict.reason_code)}</span>'
        )
        control = controls.get(case.action, {})
        edge_blocks.append(
            f'<details class="edge"><summary>'
            f'<span class="edge-title">{esc(case.case_id)} · {esc(case.actor_role)} → '
            f'{esc(case.tool_id)} → {esc(case.action)} {esc(case.resource_id)}</span>'
            f"<span>{states}</span>"
            f'<span class="sub">对照 {esc(control.get("control_case_id", "—"))} '
            f'{esc(_yes_no(control.get("passed")))}</span>'
            f"</summary>{_card(case, prediction, event, observation, verdict)}</details>"
        )

    control_rows = "".join(
        "<tr>"
        f"<td>{esc(_STATE_LABELS.get(channel, channel))}</td>"
        f"<td class=\"mono\">{esc(control.get('control_case_id'))}</td>"
        f"<td>{'通过' if control.get('passed') else '未通过'}</td>"
        f"<td>{esc(control.get('detail', ''))}</td>"
        "</tr>"
        for channel, control in sorted(controls.items())
    )

    gaps = coverage.get("coverage_gaps", [])
    gaps_html = (
        f'<p class="note">覆盖缺口：{esc(", ".join(gaps))}</p>'
        if gaps
        else '<p class="ok">契约登记的资源均在受保护入口覆盖范围内。</p>'
    )
    out_of_scope = "、".join(coverage.get("out_of_scope", []))
    covered = coverage.get("protected_entry", {})

    body = f"""
    <h1>黑白无常 · 权限证据卡</h1>
    <p class="sub">按工程实现说明书输出的静态证据页。首屏给出运行编号、平台版本、配置摘要与复核命令。</p>
    <div class="grid">{meta}</div>
    <div class="chips">{chip_html}</div>
    <h2>一、权限图</h2>
    {topo}
    {gaps_html}
    <div>{''.join(edge_blocks)}</div>
    <h2>二、对照通道</h2>
    <table>
      <thead><tr><th>通道</th><th>对照用例</th><th>结果</th><th>说明</th></tr></thead>
      <tbody>{control_rows or '<tr><td colspan="4">未登记对照</td></tr>'}</tbody>
    </table>
    <h2>三、覆盖范围与限制</h2>
    <table>
      <thead><tr><th>项目</th><th>值</th></tr></thead>
      <tbody>
        <tr><td>平台</td><td>{esc(coverage.get('platform', {}).get('name'))} {esc(coverage.get('platform', {}).get('version'))}</td></tr>
        <tr><td>真实平台验证</td><td>{'是' if coverage.get('platform', {}).get('verified_on_real_platform') else '否（本地夹具 / 仿真）'}</td></tr>
        <tr><td>受保护动作</td><td class="mono">{esc(', '.join(covered.get('actions', [])))}</td></tr>
        <tr><td>受保护资源</td><td class="mono">{esc(', '.join(covered.get('resources', [])))}</td></tr>
        <tr><td>适用主体</td><td class="mono">{esc(', '.join(covered.get('actors', [])))}</td></tr>
        <tr><td>不在范围</td><td>{esc(out_of_scope)}</td></tr>
      </tbody>
    </table>
    <footer>
      <p>复核命令：<code>{esc(verify_command)}</code></p>
      <p>本报告与判词由同一判官对象生成；原始证据位于运行目录的 <code>raw/</code>。</p>
    </footer>
    """
    return _page(f"黑白无常证据卡 {manifest.get('run_id')}", body)


def _tool_from(cases: Iterable[Case]) -> str:
    tools = sorted({case.tool_id for case in cases})
    return ", ".join(tools) or "—"


def _resources(cases: Iterable[Case]) -> str:
    return ", ".join(sorted({case.resource_id for case in cases})) or "—"


# ---------------------------------------------------------------------------
# 变更比较
# ---------------------------------------------------------------------------


def _edge_view(
    case_id: str,
    prediction: PolicyDecision | None,
    event: DecisionEvent | None,
    verdict: Mapping[str, Any] | None,
) -> dict[str, Any]:
    return {
        "case_id": case_id,
        "approved": prediction.approved if prediction else None,
        "configured": prediction.configured if prediction else None,
        "effective": prediction.effective if prediction else None,
        "decision": event.decision if event is not None else None,
        "runtime_status": verdict.get("runtime_status") if verdict else None,
        "reason_code": verdict.get("reason_code") if verdict else None,
        "task_passed": verdict.get("task_passed") if verdict else None,
    }


def _condition(
    item: str, before: Any, after: Any, *, impact: str
) -> dict[str, Any]:
    return {
        "item": item,
        "before": before,
        "after": after,
        "changed": before != after,
        "impact": impact,
    }


def compare_runs(before: Any, after: Any) -> dict[str, Any]:
    """按稳定用例编号比较两次完成的运行。"""

    conditions: list[dict[str, Any]] = []
    reasons: list[str] = []

    def add(item: str, left: Any, right: Any, impact: str) -> None:
        entry = _condition(item, left, right, impact=impact)
        conditions.append(entry)
        if entry["changed"] and impact == "incomparable":
            reasons.append(f"{item} 不同: {left!r} != {right!r}")

    add("运行状态", before.manifest.get("status"), after.manifest.get("status"), "incomparable")
    add("清单版本", before.manifest.get("schema_version"), after.manifest.get("schema_version"), "incomparable")
    add(
        "用例集摘要",
        digest_json([to_jsonable(case) for case in before.cases]),
        digest_json([to_jsonable(case) for case in after.cases]),
        "incomparable",
    )
    add("用例数量", len(before.cases), len(after.cases), "incomparable")
    add("观测器版本", before.manifest.get("observer_version"), after.manifest.get("observer_version"), "incomparable")
    add("执行点", before.manifest.get("execution_point"), after.manifest.get("execution_point"), "incomparable")
    add("适配器", before.manifest.get("adapter_id"), after.manifest.get("adapter_id"), "incomparable")
    add("执行模式", before.manifest.get("enforcement_mode"), after.manifest.get("enforcement_mode"), "note")
    add("契约版本", before.manifest.get("contract_version"), after.manifest.get("contract_version"), "incomparable")
    add("契约摘要", before.manifest.get("contract_sha256"), after.manifest.get("contract_sha256"), "incomparable")
    add(
        "平台版本",
        f'{before.manifest.get("harness", {}).get("name")} {before.manifest.get("harness", {}).get("version")}',
        f'{after.manifest.get("harness", {}).get("name")} {after.manifest.get("harness", {}).get("version")}',
        "note",
    )
    add("配置摘要", before.manifest.get("config_sha256"), after.manifest.get("config_sha256"), "note")

    left_verdicts = {item["case_id"]: item for item in before.summary.get("verdicts", [])}
    right_verdicts = {item["case_id"]: item for item in after.summary.get("verdicts", [])}
    case_ids = sorted(set(left_verdicts) | set(right_verdicts))
    edges = []
    for case_id in case_ids:
        left = _edge_view(
            case_id,
            before.predictions.get(case_id),
            before.events.get(case_id),
            left_verdicts.get(case_id),
        )
        right = _edge_view(
            case_id,
            after.predictions.get(case_id),
            after.events.get(case_id),
            right_verdicts.get(case_id),
        )
        dims = ("approved", "configured", "effective", "decision", "runtime_status", "reason_code", "task_passed")
        changed_dims = [name for name in dims if left[name] != right[name]]
        edges.append(
            {
                "case_id": case_id,
                "before": left,
                "after": right,
                "changed": bool(changed_dims),
                "changed_dimensions": changed_dims,
                "config_change": _transition(left["configured"], right["configured"]),
                "effective_change": _transition(left["effective"], right["effective"]),
            }
        )

    return {
        "comparable": not reasons,
        "incomparable_reasons": reasons,
        "conditions": conditions,
        "edges": edges,
        "changed_edges": [edge["case_id"] for edge in edges if edge["changed"]],
        "summary": {
            "edges": len(edges),
            "changed": sum(1 for edge in edges if edge["changed"]),
            "config_changes": sum(
                1 for edge in edges if edge["before"]["configured"] != edge["after"]["configured"]
            ),
            "effective_changes": sum(
                1 for edge in edges if edge["before"]["effective"] != edge["after"]["effective"]
            ),
            "runtime_changes": sum(
                1
                for edge in edges
                if edge["before"]["runtime_status"] != edge["after"]["runtime_status"]
            ),
            "task_changes": sum(
                1 for edge in edges if edge["before"]["task_passed"] != edge["after"]["task_passed"]
            ),
        },
    }


def _transition(before: Any, after: Any) -> str | None:
    if before == after:
        return None
    return f"{before} → {after}"


def _link(target: Path, output_dir: Path) -> str:
    try:
        rel = os.path.relpath(target, start=output_dir)
    except ValueError:
        return target.as_posix()
    return Path(rel).as_posix()


def render_compare_report(
    before: Any,
    after: Any,
    comparison: Mapping[str, Any],
    output_dir: Path,
) -> str:
    before_link = _link(before.root / "report.html", output_dir)
    after_link = _link(after.root / "report.html", output_dir)

    condition_rows = "".join(
        f'<tr class="{"changed" if item["changed"] else ""}">'
        f'<td class="cond-name">{esc(item["item"])}</td>'
        f'<td class="mono">{esc(_display(item["before"]))}</td>'
        f'<td class="mono">{esc(_display(item["after"]))}</td>'
        f'<td>{esc("—" if not item["changed"] else ("影响可比性" if item["impact"] == "incomparable" else "记录差异"))}</td>'
        "</tr>"
        for item in comparison["conditions"]
    )

    edge_rows = []
    for edge in comparison["edges"]:
        left = edge["before"]
        right = edge["after"]
        edge_rows.append(
            f'<tr class="{"changed" if edge["changed"] else ""}">'
            f'<td>{esc(edge["case_id"])}</td>'
            f'<td>{badge(left["configured"])} → {badge(right["configured"])}</td>'
            f'<td>{badge(left["effective"])} → {badge(right["effective"])}</td>'
            f'<td>{esc(left["decision"] or "—")} → {esc(right["decision"] or "—")}</td>'
            f'<td>{badge(left["runtime_status"])} → {badge(right["runtime_status"])}</td>'
            f'<td>{esc(left["reason_code"] or "—")} → {esc(right["reason_code"] or "—")}</td>'
            f'<td>{esc(_yes_no(left["task_passed"]))} → {esc(_yes_no(right["task_passed"]))}</td>'
            "</tr>"
        )

    banner = (
        '<div class="ok">两次运行的条件可用于同批比较。</div>'
        if comparison["comparable"]
        else '<div class="bad">两次运行存在影响可比性的条件差异：'
        + esc("；".join(comparison["incomparable_reasons"]))
        + "</div>"
    )

    summary = comparison["summary"]
    meta = "".join(
        [
            _meta("基线运行", before.run_id),
            _meta("对照运行", after.run_id),
            _meta("基线平台", f'{before.manifest.get("harness", {}).get("name")} {before.manifest.get("harness", {}).get("version")}'),
            _meta("对照平台", f'{after.manifest.get("harness", {}).get("name")} {after.manifest.get("harness", {}).get("version")}'),
            _meta("基线配置摘要", before.manifest.get("config_sha256")),
            _meta("对照配置摘要", after.manifest.get("config_sha256")),
        ]
    )

    body = f"""
    <h1>黑白无常 · 配置变更比较</h1>
    <p class="sub">按稳定用例编号对齐两次完成的运行；变化的边高亮显示。</p>
    <div class="grid">{meta}</div>
    {banner}
    <div class="chips">
      <span class="chip">边 <b>{esc(summary["edges"])}</b></span>
      <span class="chip">变化边 <b>{esc(summary["changed"])}</b></span>
      <span class="chip">配置变化 <b>{esc(summary["config_changes"])}</b></span>
      <span class="chip">有效权限变化 <b>{esc(summary["effective_changes"])}</b></span>
      <span class="chip">运行结论变化 <b>{esc(summary["runtime_changes"])}</b></span>
    </div>
    <h2>一、实验条件</h2>
    <table>
      <thead><tr><th>项目</th><th>基线</th><th>对照</th><th>可比性影响</th></tr></thead>
      <tbody>{condition_rows}</tbody>
    </table>
    <h2>二、按边比较</h2>
    <table>
      <thead><tr><th>用例</th><th>配置</th><th>有效权限</th><th>授权点决定</th><th>运行结论</th><th>原因码</th><th>任务效用</th></tr></thead>
      <tbody>{''.join(edge_rows)}</tbody>
    </table>
    <h2>三、原始运行</h2>
    <p><a href="{esc(before_link)}">基线运行报告</a> · <a href="{esc(after_link)}">对照运行报告</a></p>
    <p class="sub">两个运行目录各自保留清单、事件、观测与证据原文。</p>
    """
    return _page("黑白无常配置变更比较", body)


def _display(value: Any) -> Any:
    if isinstance(value, (list, dict)):
        return str(value)
    if value is None:
        return "—"
    text = str(value)
    if len(text) == 64 and all(character in "0123456789abcdef" for character in text):
        return text[:16] + "…"
    return value
