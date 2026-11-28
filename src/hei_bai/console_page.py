"""控制台页面：把运行视图渲染成单文件、离线可打开的 HTML。

复用 ``report.py`` 的转义与状态语义；页面不引用任何外部资源，数据集以
``<script type="application/json">`` 内嵌，因此可以直接双击打开，也可以在
没有网络的答辩现场使用。
"""

from __future__ import annotations

import json
from typing import Any, Mapping

from .report import esc

_CSS = """
:root{
  --paper:#f7f4ec; --card:#fffdf8; --ink:#1b1a17; --muted:#6f6a60;
  --line:#e3ddcf; --line-strong:#cbc3b2;
  --green:#14785a; --red:#b02a24; --amber:#9a6708; --purple:#6b3fa0; --gray:#8b857a;
  --blue:#2c5a8f; --shadow:0 1px 2px rgba(27,26,23,.06),0 8px 24px rgba(27,26,23,.05);
}
*{box-sizing:border-box}
html,body{margin:0}
body{
  background:
    radial-gradient(1200px 600px at 12% -10%, #efe9db 0%, rgba(239,233,219,0) 60%),
    radial-gradient(900px 500px at 95% 0%, #ece6d8 0%, rgba(236,230,216,0) 55%),
    var(--paper);
  color:var(--ink);
  font:14px/1.6 "Segoe UI","Microsoft YaHei","PingFang SC",system-ui,sans-serif;
  -webkit-font-smoothing:antialiased;
}
.serif{font-family:Georgia,"Songti SC","Noto Serif SC","STSong",serif}
.mono{font-family:"Cascadia Mono",Consolas,"Courier New",monospace;font-variant-ligatures:none}
a{color:var(--blue)}
.wrap{max-width:1500px;margin:0 auto;padding:0 22px 56px}

/* ---------- hero ---------- */
.hero{
  background:
    radial-gradient(900px 300px at 85% 120%, rgba(255,255,255,.08), rgba(255,255,255,0) 70%),
    linear-gradient(135deg,#171614 0%,#211f1b 55%,#191815 100%);
  color:#f3efe6;padding:26px 0 22px;border-bottom:1px solid #000;
}
.hero .wrap{display:flex;gap:22px;align-items:flex-start;justify-content:space-between;flex-wrap:wrap;padding-bottom:0}
.brand{display:flex;gap:16px;align-items:center;min-width:0}
.seal{
  width:58px;height:58px;border-radius:10px;background:#a52a22;color:#fff8ee;
  display:grid;place-items:center;font-size:19px;letter-spacing:2px;
  box-shadow:inset 0 0 0 2px rgba(255,255,255,.22),0 6px 18px rgba(0,0,0,.35);
  writing-mode:vertical-rl;text-orientation:upright;line-height:1.05;padding:4px;
}
h1{margin:0;font-size:26px;letter-spacing:.5px;font-weight:600}
.hero .sub{margin:4px 0 0;color:#bdb6a8;font-size:12.5px;letter-spacing:.3px}
.hero-tools{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
select,input{font:inherit;color:inherit}
select{
  background:#26241f;color:#f3efe6;border:1px solid #46423a;border-radius:8px;
  padding:8px 10px;min-width:260px;max-width:100%;
}
.hero .chip{background:rgba(255,255,255,.06);border-color:#4a463d;color:#efe9dc}
.chip{
  display:inline-flex;align-items:center;gap:6px;padding:5px 11px;border-radius:999px;
  border:1px solid var(--line);background:var(--card);font-size:12px;color:var(--muted);
  white-space:nowrap;
}
.chip b{color:var(--ink);font-weight:600}
.chip.mode-guarded{border-color:#8fb9a8;background:#eaf4ee;color:#115c45}
.chip.mode-native{border-color:#d9c08a;background:#fbf3df;color:#7a5607}
.chip.ok{border-color:#9fc9b6;background:#eaf5ef;color:#116048}
.chip.bad{border-color:#dcb0ab;background:#fbeceb;color:#96231d}

/* ---------- banner ---------- */
.banner{display:none;margin:18px 0 0;border-radius:12px;padding:12px 16px;font-size:13px;border:1px solid}
.banner.show{display:block}
.banner.warn{background:#fdf4e1;border-color:#e2c98f;color:#6f4d06}
.banner.bad{background:#fbeceb;border-color:#dcb0ab;color:#8e211b}
.banner.ok{background:#edf6f0;border-color:#a9cdbb;color:#115c45}
.banner b{font-weight:600}

/* ---------- summary ---------- */
.summary{display:grid;grid-template-columns:minmax(0,1.4fr) minmax(0,1fr);gap:16px;margin-top:18px}
.panel{background:var(--card);border:1px solid var(--line);border-radius:14px;box-shadow:var(--shadow)}
.panel h2{margin:0;padding:12px 16px;border-bottom:1px solid var(--line);font-size:12px;letter-spacing:.14em;text-transform:uppercase;color:var(--muted);font-weight:600}
.meta-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:1px;background:var(--line)}
.meta-item{background:var(--card);padding:10px 14px}
.meta-item .k{font-size:11px;color:var(--muted);letter-spacing:.06em}
.meta-item .v{margin-top:2px;font-size:12.5px;word-break:break-all}
.agents{display:flex;flex-direction:column;gap:0}
.agent{display:flex;gap:10px;align-items:center;padding:9px 14px;border-bottom:1px solid var(--line)}
.agent:last-child{border-bottom:0}
.avatar{width:30px;height:30px;border-radius:8px;display:grid;place-items:center;font-size:12px;background:#efe9dc;border:1px solid var(--line-strong);color:#4a453c}
.agent .who{min-width:0}
.agent .who b{display:block;font-size:12.5px;font-weight:600;word-break:break-all}
.agent .who span{font-size:11.5px;color:var(--muted)}
.counts{display:flex;flex-wrap:wrap;gap:7px;padding:12px 14px}
.count{display:inline-flex;align-items:center;gap:6px;border:1px solid var(--line);border-radius:999px;padding:4px 10px;font-size:12px;background:#fff}
.dot{width:8px;height:8px;border-radius:50%;display:inline-block}
.dot.allowed{background:var(--green)} .dot.denied{background:var(--red)}
.dot.insufficient{background:var(--amber)} .dot.isolated{background:var(--purple)}
.dot.aborted{background:var(--gray)} .dot.pending{background:var(--line-strong)}
.dot.not_recorded{background:var(--line-strong)} .dot.not_applicable{background:var(--line-strong)}

/* ---------- layout ---------- */
.grid3{display:grid;grid-template-columns:252px minmax(0,1fr) 372px;gap:16px;margin-top:16px;align-items:start}
.pane{background:var(--card);border:1px solid var(--line);border-radius:14px;box-shadow:var(--shadow);overflow:hidden}
.pane-head{padding:11px 14px;border-bottom:1px solid var(--line);display:flex;align-items:center;justify-content:space-between;gap:8px}
.pane-head h2{margin:0;font-size:12px;letter-spacing:.14em;text-transform:uppercase;color:var(--muted);font-weight:600}

/* cases */
.filters{padding:10px 12px;border-bottom:1px solid var(--line);display:flex;flex-direction:column;gap:8px}
.filters input{background:#fff;border:1px solid var(--line-strong);border-radius:8px;padding:7px 10px;font-size:12.5px;width:100%}
.chips{display:flex;flex-wrap:wrap;gap:6px}
.fchip{cursor:pointer;border:1px solid var(--line);background:#fff;border-radius:999px;padding:3px 9px;font-size:11.5px;color:var(--muted);user-select:none}
.fchip.on{background:#1c1b18;border-color:#1c1b18;color:#f6f1e6}
.case-list{max-height:calc(100vh - 300px);overflow:auto}
.case{display:block;width:100%;text-align:left;background:transparent;border:0;border-bottom:1px solid var(--line);padding:10px 12px 10px 14px;cursor:pointer;position:relative}
.case:hover{background:#fbf8f0}
.case.on{background:#f4efe2}
.case.on::before{content:"";position:absolute;left:0;top:0;bottom:0;width:3px;background:var(--ink)}
.case .row1{display:flex;align-items:center;justify-content:space-between;gap:8px}
.case .cid{font-weight:600;font-size:13px;letter-spacing:.02em}
.case .act{font-size:11.5px;color:var(--muted)}
.case .res{margin-top:2px;font-size:11.5px;color:var(--muted);word-break:break-all}
.mini{font-size:10.5px;padding:1px 7px;border-radius:999px;border:1px solid;white-space:nowrap}
.mini.allowed{color:var(--green);border-color:#a9cdbb;background:#eef7f1}
.mini.denied{color:var(--red);border-color:#e0b6b1;background:#fbeeec}
.mini.insufficient{color:var(--amber);border-color:#e3cb96;background:#fcf5e6}
.mini.isolated{color:var(--purple);border-color:#cdbcea;background:#f3eefb}
.mini.aborted{color:#57534a;border-color:#c9c3b6;background:#f1eee6}
.mini.pending,.mini.not_recorded,.mini.not_applicable{color:#6f6a60;border-color:#d9d3c6;background:#f6f3ec}

/* flow */
.flow-head{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:10px 14px;border-bottom:1px solid var(--line);flex-wrap:wrap}
.legend{display:flex;gap:10px;flex-wrap:wrap;font-size:11.5px;color:var(--muted)}
.legend span{display:inline-flex;align-items:center;gap:5px}
.transport{display:flex;gap:6px;align-items:center}
button.btn{
  font:inherit;font-size:12px;padding:6px 12px;border-radius:8px;border:1px solid var(--line-strong);
  background:#fff;color:var(--ink);cursor:pointer;
}
button.btn:hover{border-color:#a9a294;background:#faf7f0}
button.btn.primary{background:#1c1b18;border-color:#1c1b18;color:#f7f2e7}
button.btn:disabled{opacity:.45;cursor:not-allowed}
.progress{font-size:11.5px;color:var(--muted);min-width:74px;text-align:right}
.steps{display:flex;flex-wrap:wrap;gap:6px;padding:10px 14px;border-bottom:1px solid var(--line);background:#fbf9f2}
.step{flex:0 0 auto;display:flex;align-items:center;gap:6px;border:1px solid var(--line);background:#fff;border-radius:999px;padding:4px 10px 4px 5px;font-size:11.5px;color:var(--muted);cursor:pointer}
.step .n{width:18px;height:18px;border-radius:50%;display:grid;place-items:center;background:#efe9dc;color:#4a453c;font-size:10.5px}
.step.on{background:#1c1b18;border-color:#1c1b18;color:#f7f2e7}
.step.on .n{background:#f7f2e7;color:#1c1b18}
.lanes{display:grid;grid-template-columns:2.3rem repeat(3,minmax(0,1fr));gap:8px 12px;padding:14px 14px 18px}
.lane-head{display:flex;flex-direction:column;gap:1px;padding:0 2px 8px;border-bottom:2px solid var(--line-strong);margin-bottom:2px}
.lane-head b{font-size:13px;letter-spacing:.05em}
.lane-head span{font-size:10.5px;color:var(--muted)}
.lane-head.white{border-color:#9fb4cc}
.lane-head.judge{border-color:#d3b97e}
.lane-head.black{border-color:#b3a7c4}
.gutter{position:relative}
.step-cell{display:flex;align-items:flex-start;justify-content:center;padding-top:9px;position:relative}
.step-cell .num{font-family:"Cascadia Mono",Consolas,monospace;font-size:10px;color:#a49c8d;background:var(--paper);border:1px solid var(--line);border-radius:999px;padding:1px 5px;z-index:1}
.step-cell::before{content:"";position:absolute;top:15px;bottom:-14px;left:50%;width:1px;background:linear-gradient(var(--line-strong),var(--line))}
.step-cell.last::before{display:none}
.cell{min-width:0;display:flex}
.cell.blank{min-height:12px}
.node{
  position:relative;text-align:left;width:100%;background:var(--card);border:1px solid var(--line);
  border-left:3px solid var(--gray);border-radius:11px;padding:9px 11px 10px;cursor:pointer;
  transition:box-shadow .16s ease,transform .16s ease,border-color .16s ease;
}
.node:hover{transform:translateY(-1px);box-shadow:var(--shadow)}
.node .top{display:flex;align-items:center;justify-content:space-between;gap:6px}
.node .title{font-size:12.5px;font-weight:600;letter-spacing:.02em}
.node .summary{margin-top:3px;font-size:11.5px;color:var(--muted);line-height:1.45;word-break:break-word}
.node.status-allowed{border-left-color:var(--green)}
.node.status-denied{border-left-color:var(--red)}
.node.status-insufficient{border-left-color:var(--amber)}
.node.status-isolated{border-left-color:var(--purple)}
.node.status-aborted{border-left-color:var(--gray);background:#f4f1ea}
.node.status-not_recorded,.node.status-not_applicable,.node.status-pending{border-left-color:var(--line-strong);background:#faf8f2}
.node.active{box-shadow:0 0 0 2px rgba(28,27,24,.16),var(--shadow);border-color:#b8b0a0}
.flow.playing .node:not(.active){opacity:.62}
.empty-note{padding:18px 14px;color:var(--muted);font-size:12.5px}
@media (max-width:760px){
  .lanes{grid-template-columns:1.6rem repeat(3,minmax(0,1fr));gap:8px}
  .lane-head b{font-size:12px}
}

/* inspector */
.inspector{position:sticky;top:14px;max-height:calc(100vh - 32px);overflow:auto}
.insp-body{padding:12px 14px}
.kv{display:grid;grid-template-columns:104px minmax(0,1fr);gap:4px 10px;font-size:12px}
.kv dt{color:var(--muted);font-size:11.5px}
.kv dd{margin:0;word-break:break-all}
.digest{font-family:"Cascadia Mono",Consolas,monospace;font-size:11px}
.node-detail{margin-top:14px;padding-top:12px;border-top:1px dashed var(--line-strong)}
.node-detail h3{margin:0 0 8px;font-size:13px;display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.evidence{margin-top:14px;padding-top:12px;border-top:1px dashed var(--line-strong)}
.evidence h3{margin:0 0 8px;font-size:13px}
details.raw{border:1px solid var(--line);border-radius:9px;margin:6px 0;background:#fff}
details.raw>summary{cursor:pointer;padding:7px 10px;font-size:11.5px;display:flex;gap:8px;align-items:center;justify-content:space-between}
details.raw>summary .p{font-family:"Cascadia Mono",Consolas,monospace;word-break:break-all}
details.raw pre{margin:0;padding:10px 12px;border-top:1px solid var(--line);background:#fbfaf5;font-size:10.8px;line-height:1.5;max-height:260px;overflow:auto;white-space:pre-wrap;word-break:break-all}
.muted{color:var(--muted)}
.hr{height:1px;background:var(--line);margin:12px 0}
.note{font-size:11px;color:var(--muted);margin-top:10px}

@media (max-width:1240px){
  .grid3{grid-template-columns:1fr}
  .inspector{position:static;max-height:none}
  .case-list{max-height:340px}
}
@media (max-width:760px){
  .summary{grid-template-columns:1fr}
  h1{font-size:21px}
}
"""

_JS = """
const DATA = JSON.parse(document.getElementById('dataset').textContent);
const LANE_ORDER = ['white','judge','black'];
const state = {run:0, caseId:null, status:'all', q:'', node:null, step:-1, playing:false, timer:null};

// 支持 ?run=0&case=T03 深链，便于演示脚本与截图直接定位场景。
const params = new URLSearchParams(location.search);
if (params.get('run')){
  const idx = DATA.runs.findIndex((r,i) => String(i) === params.get('run') || r.run_id === params.get('run'));
  if (idx >= 0) state.run = idx;
}
if (params.get('case')) state.caseId = params.get('case');
if (params.get('status')) state.status = params.get('status');

const $ = (sel) => document.querySelector(sel);
const esc = (value) => String(value == null ? '' : value)
  .replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')
  .replace(/"/g,'&quot;').replace(/'/g,'&#39;');
const shortDigest = (value) => value ? String(value).slice(0,12) + '…' : '—';

function run(){ return DATA.runs[state.run]; }
function caseView(){
  const r = run(); if (!r || !r.cases.length) return null;
  return r.cases.find(c => c.case_id === state.caseId) || r.cases[0];
}
function nodeOf(cv, id){ return cv && cv.nodes.find(n => n.id === id) || null; }
function stopTimer(){ if (state.timer) { clearInterval(state.timer); state.timer = null; } state.playing = false; }

function renderRunSelect(){
  const sel = $('#run-select');
  sel.innerHTML = DATA.runs.map((r,i) =>
    `<option value="${i}">${esc(r.profile_id || r.id)} · ${esc(r.run_id || r.id)} · ${esc(r.mode_label)}</option>`
  ).join('');
  sel.value = String(state.run);
}

function renderHeader(){
  const r = run();
  const mode = $('#mode-badge');
  mode.className = 'chip ' + (r.mode === 'guarded' ? 'mode-guarded' : 'mode-native');
  mode.innerHTML = `<b>${esc(r.mode_label)}</b>`;
  const verify = $('#verify-badge');
  verify.className = 'chip ' + (r.verified ? 'ok' : 'bad');
  verify.innerHTML = r.verified ? 'verify 通过' : 'verify 失败';
  $('#banner').className = 'banner show ' + (!r.verified ? 'bad' : (r.status !== 'completed' ? 'warn' : 'ok'));
  if (!r.verified){
    $('#banner').innerHTML = `<b>无法验证：</b>证据包核对失败，本次运行不得显示为成功。${r.verify_problems.length ? '（' + esc(r.verify_problems.join('；')) + '）' : ''}`;
  } else if (r.status !== 'completed'){
    $('#banner').innerHTML = `<b>运行中止：</b>证据包未正常收尾，不能用它证明防护成功。`;
  } else if (r.mode === 'native'){
    $('#banner').innerHTML = `<b>观察模式：</b>只记录与展示，不阻断。界面里的“允许”不代表防护生效。`;
  } else {
    $('#banner').innerHTML = `证据一致，判词来自 verdicts.json；所有节点都能追溯到 raw/ 原始文件。`;
  }
}

function renderMeta(){
  const r = run();
  const items = [
    ['运行编号', r.run_id || '—'],
    ['配置', r.profile_id || '—'],
    ['平台', `${(r.harness||{}).name||'—'} ${(r.harness||{}).version||''}`],
    ['适配器', `${r.adapter_id||'—'} ${r.adapter_version||''}`],
    ['执行点', r.execution_point || '—'],
    ['模式', r.mode_label],
    ['结果状态', r.result_state || '—'],
    ['完成时间', r.completed_at || '—'],
  ];
  $('#run-meta').innerHTML = items.map(([k,v]) =>
    `<div class="meta-item"><div class="k">${esc(k)}</div><div class="v mono">${esc(v)}</div></div>`
  ).join('');
  const agents = (r.agents||[]).map(a => `
    <div class="agent">
      <div class="avatar">${esc((a.role||'?').slice(0,2))}</div>
      <div class="who"><b>${esc(a.actor_id)}</b>
        <span>${esc(a.role)} · 父 ${esc(a.parent_actor_id || '无')} · ${(a.cases||[]).length} 个用例</span></div>
    </div>`).join('') || '<div class="agent"><div class="who"><span>本包没有登记 Agent</span></div></div>';
  $('#agents').innerHTML = agents;
  const order = ['allowed','denied','insufficient','isolated','aborted','not_recorded'];
  $('#counts').innerHTML = order.map(k => {
    const n = (r.counts||{})[k] || 0;
    return `<span class="count"><i class="dot ${k}"></i>${esc(DATA.status_labels[k])} <b>${n}</b></span>`;
  }).join('');
}

function filteredCases(){
  const r = run();
  return r.cases.filter(cv => {
    if (state.status !== 'all' && cv.status !== state.status) return false;
    if (state.q){
      const hay = `${cv.case_id} ${cv.resource_id} ${cv.action} ${cv.status_label}`.toLowerCase();
      if (!hay.includes(state.q.toLowerCase())) return false;
    }
    return true;
  });
}

function renderCases(){
  const r = run();
  const chips = [['all','全部'],['allowed','允许'],['denied','拒绝'],['insufficient','证据不足'],['isolated','隔离'],['aborted','中止']];
  $('#status-filter').innerHTML = chips.map(([k,label]) =>
    `<span class="fchip ${state.status===k?'on':''}" data-status="${k}">${label}</span>`
  ).join('');
  $('#status-filter').querySelectorAll('[data-status]').forEach(el => el.onclick = () => {
    state.status = el.dataset.status; renderCases();
  });
  const items = filteredCases();
  if (!r.cases.length){
    $('#case-list').innerHTML = '<div class="empty-note">本包没有可用用例（缺少 manifest 或用例清单），状态统一为“无法验证”。</div>';
    return;
  }
  $('#case-list').innerHTML = items.length ? items.map(cv => `
    <button class="case ${cv.case_id===state.caseId?'on':''}" data-case="${esc(cv.case_id)}">
      <div class="row1"><span class="cid">${esc(cv.case_id)}</span>
        <span class="mini ${esc(cv.status)}">${esc(cv.status_label)}</span></div>
      <div class="act">${esc(cv.action)} · ${esc(cv.actor_role)}${cv.risk_level ? ' · 风险 '+esc(cv.risk_level) : ''}</div>
      <div class="res mono">${esc(cv.resource_id)}</div>
    </button>`).join('') : '<div class="empty-note">没有匹配的用例</div>';
  $('#case-list').querySelectorAll('[data-case]').forEach(el => el.onclick = () => {
    state.caseId = el.dataset.case; state.node = null; state.step = -1; stopTimer();
    renderCases(); renderFlow(); renderInspector();
  });
}

function renderSteps(){
  const cv = caseView();
  $('#steps').innerHTML = (DATA.steps||[]).map((s,i) => {
    const node = cv ? nodeOf(cv, s.id) : null;
    const status = node ? node.status : 'not_recorded';
    return `<button class="step ${state.node===s.id?'on':''}" data-node="${esc(s.id)}" title="${esc(s.title)}">
      <span class="n">${String(i+1).padStart(2,'0')}</span>
      <i class="dot ${esc(status)}"></i>${esc(s.title)}</button>`;
  }).join('');
  $('#steps').querySelectorAll('[data-node]').forEach(el => el.onclick = () => selectNode(el.dataset.node));
}

function renderFlow(){
  const cv = caseView();
  $('#flow').className = 'flow' + (state.playing ? ' playing' : '');
  if (!cv){ $('#lanes').innerHTML = '<div class="empty-note">本运行没有用例</div>'; return; }
  const steps = DATA.steps || [];
  const heads = LANE_ORDER.map(lane =>
    `<div class="lane-head ${lane}"><b>${esc(DATA.lanes[lane].title)}</b><span>${esc(DATA.lanes[lane].subtitle)}</span></div>`
  ).join('');
  const rows = steps.map((s, idx) => {
    const node = nodeOf(cv, s.id);
    const cells = LANE_ORDER.map(lane => {
      if (lane !== s.lane || !node) return '<div class="cell blank"></div>';
      const active = state.node === node.id ? ' active' : '';
      return `<div class="cell"><button class="node status-${esc(node.status)}${active}" data-node="${esc(node.id)}">
        <div class="top"><span class="title">${esc(node.title)}</span>
          <span class="mini ${esc(node.status)}">${esc(node.status_label)}</span></div>
        <div class="summary">${esc(node.summary)}</div></button></div>`;
    }).join('');
    const last = idx === steps.length - 1 ? ' last' : '';
    return `<div class="step-cell${last}"><span class="num">${String(idx+1).padStart(2,'0')}</span></div>${cells}`;
  }).join('');
  $('#lanes').innerHTML = `<div class="gutter"></div>${heads}${rows}`;
  $('#lanes').querySelectorAll('[data-node]').forEach(el => el.onclick = () => selectNode(el.dataset.node));
  const total = steps.length;
  $('#progress').textContent = state.step < 0 ? `0 / ${total}` : `${state.step+1} / ${total}`;
}

function selectNode(id){
  state.node = id;
  const order = (DATA.steps||[]).map(s => s.id);
  state.step = order.indexOf(id);
  renderSteps(); renderFlow(); renderInspector();
}

function renderInspector(){
  const cv = caseView();
  if (!cv){
    const files = (run().orphan_raw||[]).map(item => `
      <details class="raw"><summary><span class="p">${esc(item.path)}</span><span class="muted">${item.bytes} B</span></summary>
      ${item.preview ? `<pre>${esc(item.preview)}</pre>` : '<pre class="muted">（二进制或过长，未内嵌预览）</pre>'}
      </details>`).join('') || '<p class="muted" style="font-size:11.5px">目录里没有文件</p>';
    $('#inspector').innerHTML = `
      <div class="pane-head"><h2>运行级证据</h2><span class="mini aborted">无法验证</span></div>
      <div class="insp-body">
        <p class="muted" style="margin:0 0 8px">这个目录缺少 manifest.json，控制台不会推断任何用例状态，只展示现存原始文件。</p>
        <div class="evidence"><h3>现存原始文件</h3>${files}
          <p class="note">只读展示；没有 manifest 就不能证明运行完整性。</p>
        </div>
      </div>`;
    return;
  }
  const node = state.node ? nodeOf(cv, state.node) : null;
  const base = `
    <div class="pane-head"><h2>用例 ${esc(cv.case_id)}</h2>
      <span class="mini ${esc(cv.status)}">${esc(cv.status_label)}</span></div>
    <div class="insp-body">
      <dl class="kv">
        <dt>case_id</dt><dd class="mono">${esc(cv.case_id)}</dd>
        <dt>request_id</dt><dd class="mono">${esc((cv.nodes.find(n=>n.id==='identity')||{}).details?.find(d=>d.key==='request_id')?.value || '—')}</dd>
        <dt>动作 / 资源</dt><dd>${esc(cv.action)} · <span class="mono">${esc(cv.resource_id)}</span></dd>
        <dt>角色</dt><dd>${esc(cv.actor_role)}</dd>
        <dt>决策</dt><dd>${esc(cv.decision || '—')}</dd>
        <dt>原因码</dt><dd class="mono">${esc(cv.reason_code || '—')}</dd>
        <dt>风险等级</dt><dd>${esc(cv.risk_level || '—')}</dd>
        <dt>工具启动</dt><dd>${cv.tool_started === true ? '是' : (cv.tool_started === false ? '否' : '—')}</dd>
        <dt>文件前摘要</dt><dd class="digest">${esc(cv.before_sha256 || '—')}</dd>
        <dt>文件后摘要</dt><dd class="digest">${esc(cv.after_sha256 || '—')}</dd>
      </dl>`;
  const detail = node ? `
      <div class="node-detail">
        <h3>${esc(node.title)} <span class="mini ${esc(node.status)}">${esc(node.status_label)}</span></h3>
        <p class="muted" style="margin:0 0 8px">${esc(node.summary)}</p>
        <dl class="kv">${(node.details||[]).map(d => `<dt>${esc(d.key)}</dt><dd class="mono">${esc(d.value)}</dd>`).join('')}</dl>
      </div>` : '';
  const raws = (cv.raw||[]).map(item => `
      <details class="raw"><summary><span class="p">${esc(item.path)}</span><span class="muted">${item.bytes} B</span></summary>
      ${item.preview ? `<pre>${esc(item.preview)}</pre>` : '<pre class="muted">（二进制或过长，未内嵌预览；文件保留在运行目录）</pre>'}
      </details>`).join('') || '<p class="muted" style="font-size:11.5px">本用例没有 raw/ 文件</p>';
  $('#inspector').innerHTML = base + detail + `
      <div class="evidence"><h3>原始证据</h3>${raws}
        <p class="note">控制台只读取证据包，不写入、不改动原始文件。</p>
      </div>
    </div>`;
}

function renderAll(){ renderHeader(); renderMeta(); renderCases(); renderSteps(); renderFlow(); renderInspector(); }

function play(){
  stopTimer();
  const total = (DATA.steps||[]).length;
  if (state.step >= total-1) state.step = -1;
  state.playing = true;
  const tick = () => {
    if (!state.playing) return;
    state.step += 1;
    if (state.step >= total){ state.playing = false; stopTimer(); renderFlow(); $('#progress').textContent = `${total} / ${total}`; return; }
    const id = DATA.steps[state.step].id;
    const cv = caseView();
    if (cv && nodeOf(cv, id)) state.node = id;
    renderSteps(); renderFlow(); renderInspector();
  };
  tick();
  state.timer = setInterval(tick, 650);
}
function pause(){ stopTimer(); renderFlow(); }
function restart(){ stopTimer(); state.step = -1; state.node = null; renderSteps(); renderFlow(); renderInspector(); play(); }

$('#run-select').onchange = (e) => {
  state.run = Number(e.target.value); state.caseId = null; state.node = null; state.step = -1; stopTimer();
  const r = run(); if (r.cases.length) state.caseId = r.cases[0].case_id;
  renderRunSelect(); renderAll();
};
$('#q').oninput = (e) => { state.q = e.target.value; renderCases(); };
$('#play').onclick = play;
$('#pause').onclick = pause;
$('#restart').onclick = restart;
document.addEventListener('keydown', (e) => {
  if (e.key === ' ' && e.target.tagName === 'BODY'){ e.preventDefault(); state.playing ? pause() : play(); }
});

if (!state.caseId){ const r = run(); if (r.cases.length) state.caseId = r.cases[0].case_id; }
renderRunSelect(); renderAll();
"""


def render_console(dataset: Mapping[str, Any], *, title: str | None = None) -> str:
    """渲染单文件控制台。所有动态文本都经过 HTML 转义。"""

    page_title = title or str(dataset.get("title") or "黑白无常 · 可信委派控制台")
    payload = json.dumps(dataset, ensure_ascii=False, sort_keys=True).replace("</", "<\\/")
    css = _CSS
    js = _JS
    body = f"""
<header class="hero">
  <div class="wrap">
    <div class="brand">
      <div class="seal serif">无常</div>
      <div>
        <h1 class="serif">{esc(page_title)}</h1>
        <p class="sub">谁做了什么 · 为什么被允许或拒绝 · 工具是否启动 · 结果是否可信</p>
      </div>
    </div>
    <div class="hero-tools">
      <select id="run-select" aria-label="选择运行"></select>
      <span class="chip" id="mode-badge"></span>
      <span class="chip" id="verify-badge"></span>
    </div>
  </div>
</header>

<main class="wrap">
  <div id="banner" class="banner"></div>

  <section class="summary">
    <div class="panel">
      <h2>运行身份</h2>
      <div class="meta-grid" id="run-meta"></div>
      <div class="counts" id="counts"></div>
    </div>
    <div class="panel">
      <h2>参与主体</h2>
      <div class="agents" id="agents"></div>
    </div>
  </section>

  <section class="grid3">
    <aside class="pane">
      <div class="pane-head"><h2>用例</h2><span class="muted" style="font-size:11px">按事件顺序</span></div>
      <div class="filters">
        <input id="q" placeholder="筛选用例 / 资源 / 状态" aria-label="筛选用例">
        <div class="chips" id="status-filter"></div>
      </div>
      <div class="case-list" id="case-list"></div>
    </aside>

    <section class="pane">
      <div class="flow-head">
        <div class="legend">
          <span><i class="dot allowed"></i>允许并完成</span>
          <span><i class="dot denied"></i>明确拒绝</span>
          <span><i class="dot insufficient"></i>证据不足</span>
          <span><i class="dot isolated"></i>隔离 / 恢复</span>
          <span><i class="dot aborted"></i>运行中止</span>
        </div>
        <div class="transport">
          <button class="btn primary" id="play">播放</button>
          <button class="btn" id="pause">暂停</button>
          <button class="btn" id="restart">重播</button>
          <span class="progress mono" id="progress">0 / 10</span>
        </div>
      </div>
      <div class="steps" id="steps"></div>
      <div class="flow" id="flow"><div class="lanes" id="lanes"></div></div>
    </section>

    <aside class="pane inspector" id="inspector"></aside>
  </section>
</main>

<footer class="wrap" style="padding-top:18px;color:#6f6a60;font-size:11.5px">
  黑白无常 · 控制台只读取证据包；判词与 verdicts.json 一致。离线可用，不含外部脚本与网络请求。
</footer>
"""
    return (
        "<!doctype html>\n<html lang=\"zh-CN\">\n<head>\n<meta charset=\"utf-8\">\n"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
        f"<title>{esc(page_title)}</title>\n<style>{css}</style>\n</head>\n<body>\n"
        f"{body}\n"
        f"<script type=\"application/json\" id=\"dataset\">{payload}</script>\n"
        f"<script>{js}</script>\n</body>\n</html>\n"
    )
