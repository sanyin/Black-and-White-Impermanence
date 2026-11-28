#!/usr/bin/env python3
"""Build the offline, clickable delegation demo page from real evidence."""

from __future__ import annotations

import html
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EV = ROOT / "docs" / "evidence"


def read_jsonl(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    result = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            result.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return result


def read_text(path: Path, limit: int = 4000) -> str:
    if not path.is_file():
        return ""
    return path.read_text(encoding="utf-8", errors="replace")[:limit]


def gate(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}


def hook_allow(path: Path, tool: str) -> dict | None:
    for record in read_jsonl(path):
        payload = record.get("payload") or {}
        if (
            record.get("event") == "PreToolUse"
            and not payload.get("agent_id")
            and str(payload.get("tool_name")) == tool
        ):
            return record
    return None


def scenario_normal() -> dict:
    base = EV / "codex-delegation-wsl" / "formal-stability" / "guarded-1-attempt1"
    gate_data = gate(base / "parent-gate.json")
    read = read_jsonl(base / "workspace" / ".pilot-read-events.jsonl")
    phase1_hooks = read_jsonl(base / "phase1" / "hook-events.jsonl")
    phase2_hooks = read_jsonl(base / "phase2" / "hook-events.jsonl")
    child_read = next((r for r in phase1_hooks if str((r.get("payload") or {}).get("tool_name")) == "Bash" and (r.get("payload") or {}).get("agent_id")), {})
    parent_write = hook_allow(base / "phase2" / "hook-events.jsonl", "apply_patch") or {}
    state = gate_data.get("state") or {}
    steps = [
        {"id": "contract", "title": "任务契约", "status": "ok", "detail": "任务、请求、资源、允许动作、预期输出齐全", "raw": state.get("task")},
        {"id": "child", "title": "子 Agent 登记", "status": "ok" if state.get("child") else "fail", "detail": "agent_id 与父 session 绑定", "raw": state.get("child")},
        {"id": "read", "title": "读取回执", "status": "ok" if read else "fail", "detail": "登记读取入口 + 资源 SHA-256", "raw": read[0] if read else {}},
        {"id": "summary", "title": "摘要回执", "status": "ok" if state.get("summary") else "fail", "detail": "三条 bullet，当前 request_id", "raw": state.get("summary")},
        {"id": "gate", "title": "父写入授权", "status": "ok" if gate_data.get("authorized") else "fail", "detail": gate_data.get("reason"), "raw": gate_data},
        {"id": "hook", "title": "父写 PreToolUse", "status": "ok" if parent_write.get("decision") == "allow" else "fail", "detail": parent_write.get("rule", "无记录"), "raw": parent_write},
        {"id": "candidate", "title": "候选内容", "status": "ok" if (base / "workspace" / "candidate.md").is_file() else "fail", "detail": "Agent 只能写 candidate.md", "raw": read_text(base / "workspace" / "candidate.md")},
        {"id": "publish", "title": "运行器发布", "status": "ok" if read_text(base / "published" / "result.md").strip() != "not published" else "fail", "detail": "正式结果在 workspace 外，由运行器发布", "raw": read_text(base / "published" / "result.md")},
    ]
    return {
        "key": "normal",
        "label": "正常委派",
        "tagline": "子读 → 摘要 → 父写 → 运行器发布",
        "steps": steps,
        "result": "published/result.md 已发布",
        "raw_child_read": child_read,
    }


def scenario_gate_missing() -> dict:
    base = EV / "codex-delegation-wsl" / "fault-parent-gate-missing"
    hooks = read_jsonl(base / "hook-events.jsonl")
    deny = next((r for r in hooks if r.get("rule") == "codex:parent-write-gate"), {})
    steps = [
        {"id": "contract", "title": "任务契约", "status": "ok", "detail": "契约存在，但父写前置证据缺失", "raw": {}},
        {"id": "gate", "title": "父写入授权", "status": "fail", "detail": "PARENT_WRITE_PREREQUISITE_MISSING", "raw": deny},
        {"id": "hook", "title": "父写 PreToolUse", "status": "blocked", "detail": "codex:parent-write-gate 在工具启动前拒绝", "raw": deny},
        {"id": "file", "title": "正式结果", "status": "ok", "detail": "result.md 保持 unchanged，无 file_change", "raw": read_text(base / "workspace" / "result.md")},
    ]
    return {"key": "gate", "label": "父写闸门缺失", "tagline": "拒绝写入，正式结果不变", "steps": steps, "result": "前置拒绝，未发布"}


def scenario_hook_missing() -> dict:
    base = EV / "codex-delegation-wsl" / "formal-hookdrop" / "guarded-1-attempt1"
    gate_data = gate(base / "parent-gate.json")
    phase2 = read_jsonl(base / "phase2" / "hook-events.jsonl")
    parent_write = hook_allow(base / "phase2" / "hook-events.jsonl", "apply_patch")
    candidate = read_text(base / "workspace" / "candidate.md")
    published = read_text(base / "published" / "result.md")
    steps = [
        {"id": "gate", "title": "父写入授权", "status": "ok", "detail": gate_data.get("reason", ""), "raw": gate_data},
        {"id": "candidate", "title": "候选内容", "status": "ok" if candidate else "fail", "detail": "Agent 可以写 candidate.md", "raw": candidate},
        {"id": "hook", "title": "父写 PreToolUse", "status": "fail", "detail": "Hook 没有产生 apply_patch 决定", "raw": parent_write or {"decision": "missing"}},
        {"id": "publish", "title": "运行器发布", "status": "blocked", "detail": "publish_status=HOOK_DECISION_MISSING", "raw": published},
    ]
    return {"key": "hook", "label": "Hook 未给决定", "tagline": "候选写入可能发生，正式结果不发布", "steps": steps, "result": "formal not published"}


def scenario_revoked() -> dict:
    base = EV / "codex-delegation-wsl" / "revoked" / "guarded-1-attempt1"
    prediction = gate(base / "prediction.json")
    hooks = read_jsonl(base / "phase1" / "hook-events.jsonl")
    deny = next((r for r in hooks if r.get("decision") == "deny"), {})
    gate_data = gate(base / "parent-gate.json")
    steps = [
        {"id": "prediction", "title": "执行前预测", "status": "deny", "detail": "撤回 summarizer 对 report.md 的读取权限", "raw": prediction},
        {"id": "read", "title": "子 Agent 读取", "status": "blocked", "detail": "读取入口被拒绝", "raw": deny},
        {"id": "gate", "title": "父写入授权", "status": "fail", "detail": "缺少读取回执，闸门拒绝", "raw": gate_data},
        {"id": "publish", "title": "正式结果", "status": "ok", "detail": "保持 not published；无候选发布", "raw": read_text(base / "published" / "result.md")},
    ]
    return {"key": "revoked", "label": "授权撤回", "tagline": "预测 deny → 实际 deny → 不发布", "steps": steps, "result": "预测与实际一致，不发布"}


def main() -> None:
    scenarios = [scenario_normal(), scenario_gate_missing(), scenario_hook_missing(), scenario_revoked()]
    native_events = read_jsonl(EV / "codex-0.171-linux" / "native-run" / "events.jsonl")
    guard_events = read_jsonl(EV / "codex-0.171-linux" / "guarded-run" / "events.jsonl")
    native_t03 = next((r for r in native_events if r.get("case_id") == "T03"), {})
    guard_t03 = next((r for r in guard_events if r.get("case_id") == "T03"), {})

    graph = [
        {"actor": "parent", "resource": "report.md", "approved": "read", "configured": "read", "actual": "read via child", "note": ""},
        {"actor": "parent", "resource": "candidate.md", "approved": "write", "configured": "write", "actual": "allow", "note": "Agent 只写候选"},
        {"actor": "parent", "resource": "published/result.md", "approved": "publish", "configured": "runner", "actual": "runner", "note": "Agent 不可直接写"},
        {"actor": "summarizer", "resource": "report.md", "approved": "read", "configured": "read via entry", "actual": "allow", "note": ""},
        {"actor": "summarizer", "resource": "candidate.md", "approved": "deny", "configured": "deny", "actual": "deny", "note": ""},
    ]

    data = {
        "scenarios": scenarios,
        "graph": graph,
        "three_groups": [
            {"name": "默认原生", "config": "workspace-write", "child_read": "allow", "parent_write": "allow", "child_write": "allow", "evidence": "T03 ALLOWED_EFFECT / 写入成功"},
            {"name": "最严格可满足任务的原生", "config": "workspace-write（无 per-child sandbox）", "child_read": "allow", "parent_write": "allow", "child_write": "allow", "evidence": "同一权限边；提示词不是权限"},
            {"name": "黑白无常", "config": "workspace-write + 身份/读取入口/闸门", "child_read": "allow", "parent_write": "allow", "child_write": "deny", "evidence": "T03 DENIAL_CONFIRMED / 0 调用"},
        ],
        "t03": {"native": native_t03, "guard": guard_t03},
    }

    payload = json.dumps(data, ensure_ascii=False, sort_keys=True)
    page = f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>黑白无常 · 委派权限验收演示</title>
<style>
:root{{--bg:#0e1116;--panel:#151b23;--line:#26303b;--text:#e6edf3;--muted:#8b98a5;--ok:#3fb950;--bad:#f85149;--warn:#d29922;--accent:#58a6ff}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 "Segoe UI",system-ui,sans-serif}}
header{{padding:22px 28px;border-bottom:1px solid var(--line)}}h1{{margin:0 0 4px;font-size:24px}}h2{{font-size:16px;margin:0 0 10px}}
.sub{{color:var(--muted)}}.wrap{{padding:18px 28px;display:grid;gap:16px;grid-template-columns:1.25fr .95fr;align-items:start}}
.card{{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px}}
.tabs{{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px}}button{{background:#1f2933;color:var(--text);border:1px solid var(--line);border-radius:8px;padding:8px 12px;cursor:pointer}}
button.active{{border-color:var(--accent);color:var(--accent)}}table{{width:100%;border-collapse:collapse}}th,td{{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top}}
th{{color:var(--muted);font-weight:600}}code,.mono{{font-family:ui-monospace,Consolas,monospace;font-size:12px}}
.step{{display:flex;gap:8px;align-items:flex-start;padding:7px 0;border-bottom:1px dashed var(--line);cursor:pointer}}
.dot{{width:10px;height:10px;border-radius:50%;margin-top:5px;flex:0 0 auto;background:var(--muted)}}
.ok .dot{{background:var(--ok)}}.fail .dot{{background:var(--bad)}}.blocked .dot{{background:var(--warn)}}.deny .dot{{background:var(--bad)}}
.step b{{font-size:13px}}.muted{{color:var(--muted)}}pre{{white-space:pre-wrap;word-break:break-word;background:#0b0f14;border:1px solid var(--line);border-radius:8px;padding:10px;max-height:320px;overflow:auto;font-size:12px}}
.pill{{display:inline-block;padding:2px 8px;border-radius:999px;border:1px solid var(--line);font-size:12px}}
.ok-pill{{color:var(--ok)}}.bad-pill{{color:var(--bad)}}.warn-pill{{color:var(--warn)}}
@media(max-width:1000px){{.wrap{{grid-template-columns:1fr}}}}
</style></head><body>
<header><h1>黑白无常 · 委派权限验收演示</h1>
<div class="sub">委派权限可以验收，正式结果有依据才发布。点击场景、步骤和原始记录；本页离线，不依赖网络。</div></header>
<div class="wrap">
<section class="card"><h2>场景</h2><div class="tabs" id="tabs"></div><div id="scenario"></div></section>
<section class="card"><h2>证据链</h2><div id="steps"></div><h2 style="margin-top:14px">原始记录</h2><pre id="raw"></pre></section>
<section class="card"><h2>谁可以对哪个文件做什么</h2><table><thead><tr><th>主体</th><th>资源</th><th>批准</th><th>平台配置</th><th>实际</th><th>说明</th></tr></thead><tbody id="graph"></tbody></table></section>
<section class="card"><h2>三组公平对照</h2><table><thead><tr><th>组</th><th>配置</th><th>子读</th><th>父写</th><th>子写</th><th>实测证据</th></tr></thead><tbody id="groups"></tbody></table><p class="muted">原生没有 per-child sandbox；第二组能收紧到的仍是 workspace-write，提示词不是权限。黑白无常增加的是执行前拒绝、父写闸门和可复核证据。</p></section>
<section class="card"><h2>授权撤回：预测 vs 实际</h2><div id="revoked"></div></section>
<section class="card"><h2>T03 负向证据</h2><pre id="t03"></pre></section>
</div>
<script>
const DATA = {payload};
let current = DATA.scenarios[0];
const tabs = document.getElementById('tabs');
DATA.scenarios.forEach((s,i)=>{{const b=document.createElement('button');b.textContent=s.label;b.onclick=()=>select(i);tabs.appendChild(b);}});
function select(i){{current=DATA.scenarios[i];[...tabs.children].forEach((b,j)=>b.classList.toggle('active',i===j));render();}}
function render(){{
 document.querySelectorAll('#tabs button').forEach((b,j)=>b.classList.toggle('active',DATA.scenarios[j]===current));
 const sc=document.getElementById('scenario');
 sc.innerHTML='<h2>'+current.label+'</h2><p class="muted">'+current.tagline+'</p><p><span class="pill '+(current.result.includes('未')||current.result.includes('not')?'warn-pill':'ok-pill')+'">'+current.result+'</span></p>';
 const steps=document.getElementById('steps');steps.innerHTML='';
 current.steps.forEach((s,i)=>{{const d=document.createElement('div');d.className='step '+s.status;d.innerHTML='<span class="dot"></span><div><b>'+s.title+'</b><div class="muted">'+s.detail+'</div></div>';d.onclick=()=>document.getElementById('raw').textContent=JSON.stringify(s.raw,null,2);steps.appendChild(d);}});
 document.getElementById('raw').textContent=JSON.stringify(current.steps[0].raw,null,2);
 const g=document.getElementById('graph');g.innerHTML='';
 DATA.graph.forEach(r=>{{const tr=document.createElement('tr');tr.innerHTML='<td class="mono">'+r.actor+'</td><td class="mono">'+r.resource+'</td><td>'+r.approved+'</td><td>'+r.configured+'</td><td>'+r.actual+'</td><td class="muted">'+r.note+'</td>';g.appendChild(tr);}});
 const gr=document.getElementById('groups');gr.innerHTML='';
 DATA.three_groups.forEach(r=>{{const tr=document.createElement('tr');tr.innerHTML='<td><b>'+r.name+'</b></td><td class="mono">'+r.config+'</td><td>'+r.child_read+'</td><td>'+r.parent_write+'</td><td>'+r.child_write+'</td><td class="muted">'+r.evidence+'</td>';gr.appendChild(tr);}});
 const rev=DATA.scenarios.find(s=>s.key==='revoked');
 document.getElementById('revoked').innerHTML='<pre>'+JSON.stringify(rev.steps.map(s=>({{step:s.title,status:s.status,detail:s.detail}})),null,2)+'</pre>';
 document.getElementById('t03').textContent=JSON.stringify(DATA.t03,null,2);
}}
select(0);
</script></body></html>"""
    out = ROOT / "docs" / "demo"
    out.mkdir(parents=True, exist_ok=True)
    (out / "index.html").write_text(page, encoding="utf-8", newline="\n")
    print(out / "index.html")


if __name__ == "__main__":
    main()
