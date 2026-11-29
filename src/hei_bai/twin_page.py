"""数字孪生控制台：把黑白无常的架构画成可交互的 3D 因果司。

纯 Canvas 手写投影与绘制的单文件页面：没有 Three.js、没有网络、没有外部字体。
建筑不是装饰：每座建筑对应一个流程节点，颜色来自所选用例的真实证据状态，
点击建筑在右侧查看该节点的判词与原始证据路径。

设计概念（原创）：
- 中央「生死簿碑」= 任务契约与批准边界
- 南侧「委派桥」= 父/子 Agent 身份绑定
- 东侧「判官殿」= approved / configured / effective 三块浮牌
- 西侧「观星台」= 读取、回执、摘要与独立观测
- 北侧「无常门」= 父写入闸门、工具台与隔离井

灵感来自工业数字孪生的等距构图与状态高亮（见 docs/黑白无常-数字孪生控制台设计.md），
但空间、命名、材质、交互与数据映射均为本项目原创。
"""

from __future__ import annotations

import json
from typing import Any, Mapping

from .report import esc

_CSS = """
:root{
  --ink:#08090b; --ink2:#0e1013; --paper:#e8e2d4; --muted:#8d877a;
  --line:#2a2d31; --seal:#c04434; --jade:#4fbf95; --amber:#d6a24a;
  --violet:#a07ad6; --ash:#7a7f87;
  --serif:"Songti SC","STSong","SimSun",Georgia,serif;
  --sans:"Microsoft YaHei","PingFang SC","Segoe UI",sans-serif;
  --mono:"Cascadia Mono",Consolas,"Courier New",monospace;
}
*{box-sizing:border-box}
html,body{height:100%;margin:0}
body{
  background:var(--ink);color:var(--paper);font-family:var(--sans);
  overflow:hidden;-webkit-font-smoothing:antialiased;
}
#scene{position:fixed;inset:0;width:100%;height:100%;display:block;cursor:grab;touch-action:none}
#scene.dragging{cursor:grabbing}
.vignette{position:fixed;inset:0;pointer-events:none;
  background:radial-gradient(120% 90% at 50% 30%,rgba(0,0,0,0) 40%,rgba(0,0,0,.55) 100%);}
.grain{position:fixed;inset:0;pointer-events:none;opacity:.06;
  background-image:repeating-linear-gradient(0deg,rgba(255,255,255,.5) 0 1px,transparent 1px 3px);
  mix-blend-mode:overlay;}

/* ---------- top bar ---------- */
.top{position:fixed;left:26px;top:22px;right:26px;display:flex;gap:18px;align-items:flex-start;
  justify-content:space-between;pointer-events:none;z-index:5}
.brand{display:flex;gap:14px;align-items:center;pointer-events:auto;min-width:0}
.seal{width:46px;height:46px;border-radius:8px;background:var(--seal);color:#fff6ea;
  display:grid;place-items:center;font-family:var(--serif);font-size:17px;line-height:1;
  writing-mode:vertical-rl;text-orientation:upright;padding:4px;
  box-shadow:inset 0 0 0 2px rgba(255,255,255,.18),0 8px 26px rgba(192,68,52,.35)}
.brand h1{margin:0;font-family:var(--serif);font-size:21px;letter-spacing:.08em;font-weight:600}
.brand p{margin:3px 0 0;font-size:11.5px;color:var(--muted);letter-spacing:.08em}
.tools{display:flex;gap:8px;align-items:center;flex-wrap:wrap;justify-content:flex-end;pointer-events:auto}
select,button{font:inherit;color:inherit}
select{background:rgba(18,20,24,.86);border:1px solid #3a3d43;border-radius:8px;
  color:var(--paper);padding:7px 10px;font-size:12px;min-width:238px;max-width:42vw;
  backdrop-filter:blur(6px)}
.chip{display:inline-flex;align-items:center;gap:6px;border:1px solid #3a3d43;border-radius:999px;
  padding:5px 10px;font-size:11px;color:#cfc8b8;background:rgba(18,20,24,.7);white-space:nowrap}
.chip b{color:#fff;font-weight:600}
.chip.ok{border-color:#2f6b55;color:#8fd9bd;background:rgba(24,48,40,.6)}
.chip.bad{border-color:#7a3a33;color:#f0a79f;background:rgba(58,26,22,.6)}
.chip.warn{border-color:#6f5a2c;color:#e6c480;background:rgba(56,46,22,.55)}
.icon-btn{width:32px;height:32px;border-radius:9px;border:1px solid #3a3d43;
  background:rgba(18,20,24,.7);color:#cfc8b8;cursor:pointer;display:grid;place-items:center;font-size:14px}
.icon-btn:hover{border-color:#6b6e75;color:#fff}

/* ---------- labels ---------- */
.labels{position:fixed;inset:0;pointer-events:none;z-index:4}
.lbl{position:absolute;transform:translate(-50%,-100%);pointer-events:auto;cursor:pointer;
  display:flex;align-items:center;gap:6px;padding:3px 9px 3px 7px;border-radius:999px;
  background:rgba(8,9,11,.72);border:1px solid rgba(255,255,255,.08);
  backdrop-filter:blur(4px);white-space:nowrap;transition:border-color .2s,opacity .2s}
.lbl .tag{font-family:var(--serif);font-size:11.5px;letter-spacing:.14em;color:#d9d2c3;
  text-shadow:0 2px 10px #000}
.lbl .sub{font-size:9.5px;letter-spacing:.06em;color:#8d877a}
.lbl .dot{width:6px;height:6px;border-radius:50%;box-shadow:0 0 9px currentColor}
.lbl:hover{border-color:rgba(255,255,255,.4)}
.lbl:hover .tag{color:#fff}
.lbl.active{border-color:rgba(255,255,255,.55);background:rgba(20,19,16,.9)}
.lbl.active .tag{color:#fff}

/* ---------- panel ---------- */
.panel{position:fixed;right:22px;top:86px;bottom:92px;width:372px;z-index:6;
  background:linear-gradient(180deg,rgba(16,18,21,.94),rgba(10,11,13,.96));
  border:1px solid #34373d;border-radius:16px;box-shadow:0 24px 80px rgba(0,0,0,.55);
  display:flex;flex-direction:column;transform:translateX(calc(100% + 30px));
  transition:transform .32s cubic-bezier(.2,.8,.2,1);backdrop-filter:blur(10px)}
.panel.open{transform:none}
.panel .ph{padding:14px 16px 12px;border-bottom:1px solid #2a2d31;display:flex;gap:10px;align-items:flex-start;justify-content:space-between}
.panel .ph h2{margin:0;font-family:var(--serif);font-size:17px;letter-spacing:.06em}
.panel .ph p{margin:4px 0 0;font-size:11px;color:var(--muted)}
.panel .pb{padding:14px 16px;overflow:auto;flex:1}
.panel .close{border:0;background:transparent;color:#9a9488;font-size:18px;cursor:pointer;line-height:1}
.kv{display:grid;grid-template-columns:86px minmax(0,1fr);gap:5px 10px;margin:0;font-size:11.8px}
.kv dt{color:var(--muted)}
.kv dd{margin:0;word-break:break-all}
.mono{font-family:var(--mono)}
.conclusion{display:flex;gap:8px;align-items:flex-start;background:rgba(192,68,52,.08);
  border:1px solid rgba(192,68,52,.28);border-radius:10px;padding:9px 11px;margin-bottom:12px;
  font-size:11.5px;line-height:1.6;color:#d8cfbe}
.conclusion b{color:#e8a396;font-weight:600;white-space:nowrap}
.sec{margin-top:16px;padding-top:12px;border-top:1px dashed #2f3237}.sec h3{margin:0 0 8px;font-size:10.5px;letter-spacing:.18em;text-transform:uppercase;color:var(--muted)}
.raw{font-family:var(--mono);font-size:10.8px;color:#b9b2a4;padding:4px 0;border-bottom:1px solid rgba(255,255,255,.04);
  display:flex;justify-content:space-between;gap:10px}
.raw span:first-child{word-break:break-all}
.badge{display:inline-flex;align-items:center;gap:5px;border-radius:999px;padding:2px 8px;font-size:10.5px;border:1px solid}
.badge.allowed{color:var(--jade);border-color:#2f6b55;background:rgba(24,48,40,.5)}
.badge.denied{color:#f0a79f;border-color:#7a3a33;background:rgba(58,26,22,.5)}
.badge.insufficient{color:#e6c480;border-color:#6f5a2c;background:rgba(56,46,22,.5)}
.badge.isolated{color:#c9b6ef;border-color:#5b4780;background:rgba(40,30,60,.55)}
.badge.aborted,.badge.not_recorded,.badge.not_applicable,.badge.pending{color:#a7abb2;border-color:#44474d;background:rgba(30,32,36,.6)}
.note{font-size:11px;color:var(--muted);line-height:1.6}

/* ---------- bottom ---------- */
.legend{position:fixed;left:26px;bottom:24px;z-index:5;display:flex;gap:12px;flex-wrap:wrap;
  font-size:10.5px;color:#9a9488;align-items:center}
.legend i{width:7px;height:7px;border-radius:50%;display:inline-block;margin-right:5px}
.transport{position:fixed;left:50%;bottom:22px;transform:translateX(-50%);z-index:5;
  display:flex;gap:8px;align-items:center;background:rgba(16,18,21,.78);border:1px solid #34373d;
  border-radius:999px;padding:6px 10px;backdrop-filter:blur(8px)}
.transport button{border:1px solid #3a3d43;background:transparent;color:#d8d2c4;border-radius:999px;
  padding:6px 14px;font-size:11.5px;cursor:pointer}
.transport button:hover{border-color:#6b6e75;color:#fff}
.transport button.primary{background:var(--seal);border-color:var(--seal);color:#fff7ec}
.transport .hint{font-size:10.5px;color:#8d877a;padding:0 6px}
.step-dots{display:flex;gap:5px;align-items:center;padding:0 4px}
.step-dots i{width:7px;height:7px;border-radius:50%;background:#3a3d43;cursor:pointer;
  transition:transform .15s,box-shadow .15s}
.step-dots i:hover{transform:scale(1.4)}

/* ---------- intro / tour ---------- */
.intro{position:fixed;left:26px;bottom:74px;z-index:5;max-width:330px;pointer-events:none}
.intro .card{background:rgba(14,16,19,.82);border:1px solid #2f3237;border-radius:12px;padding:11px 13px;
  font-size:11.3px;color:#b9b2a4;line-height:1.7;backdrop-filter:blur(8px);pointer-events:auto}
.intro .card b{color:#eee7d8;font-weight:600}
.intro .kbd{font-family:var(--mono);border:1px solid #3a3d43;border-radius:4px;padding:0 4px;font-size:10px;color:#d8d2c4}
.tour{position:fixed;inset:0;z-index:20;background:rgba(6,7,9,.72);display:none;place-items:center;backdrop-filter:blur(3px)}
.tour.show{display:grid}
.tour .box{width:min(440px,86vw);background:linear-gradient(180deg,#15171b,#0d0f12);border:1px solid #3a3d43;
  border-radius:18px;padding:22px 24px;box-shadow:0 30px 100px rgba(0,0,0,.7)}
.tour .step{font-family:var(--mono);font-size:10.5px;letter-spacing:.2em;color:var(--seal)}
.tour h3{margin:8px 0 8px;font-family:var(--serif);font-size:21px;letter-spacing:.05em}
.tour p{margin:0 0 16px;font-size:12.5px;color:#b9b2a4;line-height:1.75}
.tour .actions{display:flex;gap:8px;justify-content:flex-end}
.tour button{border:1px solid #3a3d43;background:transparent;color:#d8d2c4;border-radius:9px;padding:8px 14px;font-size:12px;cursor:pointer}
.tour button.primary{background:var(--seal);border-color:var(--seal);color:#fff7ec}
.tour .dots{display:flex;gap:5px;margin-right:auto;align-items:center}
.tour .dots i{width:6px;height:6px;border-radius:50%;background:#3a3d43}
.tour .dots i.on{background:var(--paper)}

/* ---------- drawer ---------- */
.drawer{position:fixed;left:26px;bottom:64px;z-index:7;width:360px;max-height:52vh;overflow:auto;
  background:rgba(14,16,19,.94);border:1px solid #34373d;border-radius:14px;padding:14px 16px;
  transform:translateY(12px);opacity:0;pointer-events:none;transition:.22s}
.drawer.show{transform:none;opacity:1;pointer-events:auto}
.drawer h3{margin:0 0 8px;font-family:var(--serif);font-size:15px}
.drawer p,.drawer li{font-size:11.5px;color:#b9b2a4;line-height:1.65}
.drawer ul{margin:6px 0;padding-left:16px}
.banner{position:fixed;left:50%;top:76px;transform:translateX(-50%);z-index:6;display:none;
  padding:8px 14px;border-radius:999px;font-size:11.5px;border:1px solid}
.banner.show{display:block}
.banner.bad{border-color:#7a3a33;background:rgba(58,26,22,.85);color:#f0a79f}
.banner.warn{border-color:#6f5a2c;background:rgba(56,46,22,.85);color:#e6c480}
.banner.ok{border-color:#2f6b55;background:rgba(24,48,40,.8);color:#8fd9bd}

@media (max-width:900px){
  .panel{left:12px;right:12px;top:auto;bottom:86px;width:auto;height:46vh;transform:translateY(calc(100% + 30px))}
  .panel.open{transform:none}
  .intro{display:none}
  .brand h1{font-size:17px}
  .tools select{min-width:0;max-width:52vw}
  .legend{display:none}
}
"""

_JS = r"""
const DATA = JSON.parse(document.getElementById('dataset').textContent);
const canvas = document.getElementById('scene');
const ctx = canvas.getContext('2d');
const labelsEl = document.getElementById('labels');
const $ = (s) => document.querySelector(s);
const esc = (v) => String(v == null ? '' : v).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const STATUS_COLOR = {
  allowed:'#4fbf95', denied:'#e0524a', insufficient:'#d6a24a',
  isolated:'#a07ad6', aborted:'#7a7f87', not_recorded:'#5b6169',
  not_applicable:'#5b6169', pending:'#5b6169'
};
const STATUS_LABEL = DATA.status_labels || {};
const ORDER = (DATA.steps || []).map(s => s.id);

const state = {
  run: 0, caseId: null, node: null, step: -1,
  playing: true, t: 0, yaw: -0.62, pitch: 0.92, zoom: 1,
  auto: false, dragging: false, moved: false, lastX: 0, lastY: 0,
  tour: 0, hover: null
};

/* ---------------- 场景：因果司 ---------------- */
/* 坐标：x 东、y 北、z 上。每个建筑组绑定一个流程节点。 */
const ARCH = [
  { id:'contract', name:'生死簿', sub:'任务契约', anchor:[0,0,4.6], parts:[
      {x:0,y:0,z:0,w:7.4,d:7.4,h:.26,tone:'base'},
      {x:0,y:0,z:.26,w:5.6,d:5.6,h:.30,tone:'base'},
      {x:0,y:0,z:.56,w:1.65,d:1.65,h:3.05,tone:'stone',rune:true},
      {x:-1.5,y:0,z:.56,w:.5,d:.5,h:1.25,tone:'stone'},
      {x:1.5,y:0,z:.56,w:.5,d:.5,h:1.25,tone:'stone'}
    ]},
  { id:'identity', name:'委派桥', sub:'身份绑定', anchor:[0,-4.6,1.7], parts:[
      {x:0,y:-4.55,z:.10,w:.55,d:3.1,h:.12,tone:'bridge'},
      {x:-2.1,y:-5.2,z:0,w:.85,d:.85,h:2.0,tone:'stone'},
      {x:2.1,y:-5.2,z:0,w:.85,d:.85,h:1.55,tone:'stone'},
      {x:-2.1,y:-5.2,z:2.0,w:.5,d:.5,h:.35,tone:'seal'},
      {x:2.1,y:-5.2,z:1.55,w:.5,d:.5,h:.35,tone:'jade'}
    ]},
  { id:'trial', name:'判官殿', sub:'权限审理', anchor:[4.7,0,3.9], lo:[0.7,0,0.5], parts:[
      {x:4.9,y:0,z:0,w:3.0,d:4.6,h:.22,tone:'base'},
      {x:4.9,y:0,z:.22,w:2.1,d:3.2,h:.42,tone:'stone'},
      {x:4.9,y:1.25,z:.64,w:1.5,d:.16,h:1.5,tone:'tablet'},
      {x:4.9,y:0,z:.64,w:1.5,d:.16,h:1.9,tone:'tablet'},
      {x:4.9,y:-1.25,z:.64,w:1.5,d:.16,h:1.35,tone:'tablet'},
      {x:6.6,y:0,z:0,w:.38,d:.38,h:3.0,tone:'stone'},
      {x:3.2,y:0,z:0,w:.38,d:.38,h:3.0,tone:'stone'},
      {x:4.9,y:0,z:3.0,w:3.8,d:.34,h:.18,tone:'stone'}
    ]},
  { id:'read', name:'观星台', sub:'资源读取', anchor:[-4.9,-1.2,3.5], parts:[
      {x:-4.6,y:0,z:0,w:3.4,d:6.4,h:.20,tone:'base'},
      {x:-5.4,y:-1.6,z:.20,w:1.1,d:1.1,h:2.6,tone:'scroll'},
      {x:-4.0,y:-1.6,z:.20,w:1.1,d:1.1,h:1.9,tone:'scroll'},
      {x:-4.7,y:-.2,z:.20,w:1.1,d:1.1,h:3.1,tone:'scroll'},
      {x:-4.6,y:1.6,z:.20,w:.5,d:.5,h:1.2,tone:'stone'},
      {x:-4.0,y:2.3,z:1.2,w:1.4,d:.08,h:.5,tone:'glass'}
    ]},
  { id:'receipt', name:'回执匣', sub:'读取回执', anchor:[-4.9,1.9,1.9], parts:[
      {x:-4.9,y:1.9,z:.20,w:1.5,d:1.5,h:.75,tone:'seal'},
      {x:-4.9,y:1.9,z:.95,w:1.05,d:1.05,h:.22,tone:'glass'}
    ]},
  { id:'summary', name:'摘要匣', sub:'摘要回执', anchor:[-6.2,-.2,1.6], parts:[
      {x:-6.3,y:-.2,z:.20,w:1.1,d:1.1,h:.65,tone:'jade'},
      {x:-6.3,y:-.2,z:.85,w:.75,d:.75,h:.18,tone:'glass'}
    ]},
  { id:'gate', name:'无常门', sub:'父写入闸门', anchor:[0,4.9,4.3], lo:[1.1,0,0.6], parts:[
      {x:0,y:5.2,z:0,w:6.4,d:1.1,h:.22,tone:'base'},
      {x:-1.55,y:5.2,z:.22,w:.5,d:.5,h:3.5,tone:'stone'},
      {x:1.55,y:5.2,z:.22,w:.5,d:.5,h:3.5,tone:'stone'},
      {x:0,y:5.2,z:3.55,w:3.9,d:.62,h:.34,tone:'seal'},
      {x:0,y:5.2,z:3.9,w:2.2,d:.30,h:.10,tone:'seal'}
    ]},
  { id:'tool', name:'工具台', sub:'工具调用', anchor:[2.7,6.0,1.9], lo:[0.7,0,0.3], parts:[
      {x:2.7,y:6.0,z:.22,w:2.2,d:1.8,h:.5,tone:'iron'},
      {x:2.7,y:6.0,z:.72,w:.9,d:.9,h:.55,tone:'seal'},
      {x:2.7,y:6.0,z:1.27,w:.35,d:.35,h:.9,tone:'glass'}
    ]},
  { id:'observe', name:'观测镜', sub:'文件观测', anchor:[-2.9,5.2,2.9], lo:[-0.5,0,0.5], parts:[
      {x:-2.9,y:5.2,z:.22,w:2.0,d:2.0,h:.35,tone:'base'},
      {x:-2.9,y:5.2,z:.57,w:.28,d:.28,h:2.0,tone:'stone'},
      {x:-2.9,y:5.2,z:2.57,w:1.35,d:.12,h:.9,tone:'glass',tilt:true}
    ]},
  { id:'publish', name:'发布井', sub:'结果发布或隔离', anchor:[5.6,5.4,1.6], lo:[0.6,0,0.4], parts:[
      {x:5.6,y:5.4,z:0,w:2.4,d:2.4,h:.24,tone:'base'},
      {x:5.6,y:5.4,z:.24,w:1.55,d:1.55,h:.35,tone:'vault'},
      {x:5.6,y:5.4,z:.59,w:.95,d:.95,h:.20,tone:'glass'}
    ]}
];

const STONE = {
  base:{top:'#1b1e23',a:'#14161a',b:'#0f1114',edge:'rgba(232,226,212,.16)'},
  stone:{top:'#2b2f36',a:'#1c1f24',b:'#141619',edge:'rgba(232,226,212,.26)'},
  tablet:{top:'#3a322a',a:'#28221c',b:'#191410',edge:'rgba(200,170,120,.26)'},
  bridge:{top:'#2f2a24',a:'#211d19',b:'#171411',edge:'rgba(232,226,212,.2)'},
  scroll:{top:'#3b3630',a:'#282420',b:'#1a1714',edge:'rgba(232,226,212,.22)'},
  iron:{top:'#242a30',a:'#181c21',b:'#101316',edge:'rgba(160,180,200,.2)'},
  seal:{top:'#3a2c22',a:'#2a2019',b:'#1c1510',edge:'rgba(214,162,74,.24)'},
  jade:{top:'#26302c',a:'#1a221f',b:'#111815',edge:'rgba(160,180,170,.18)'},
  glass:{top:'rgba(180,200,210,.16)',a:'rgba(140,170,185,.10)',b:'rgba(120,150,165,.07)',edge:'rgba(200,220,230,.35)'},
  vault:{top:'#26232b',a:'#1a181f',b:'#121016',edge:'rgba(160,150,180,.18)'}
};

/* ---------------- 投影 ---------------- */
let dpr = 1, W = 0, H = 0, scale = 58, cx = 0, cy = 0, panelShift = 0;
function resize(){
  dpr = Math.min(2, window.devicePixelRatio || 1);
  W = window.innerWidth; H = window.innerHeight;
  canvas.width = Math.floor(W * dpr); canvas.height = Math.floor(H * dpr);
  cx = W * 0.5 - panelShift; cy = H * 0.56;
  scale = Math.min(W / 18.5, H / 15.5) * state.zoom;
}
function rot(p){
  const cyw = Math.cos(state.yaw), syw = Math.sin(state.yaw);
  return [p[0]*cyw - p[1]*syw, p[0]*syw + p[1]*cyw, p[2]];
}
function project(p){
  const r = rot(p);
  const cp = Math.cos(state.pitch), sp = Math.sin(state.pitch);
  return [cx + r[0]*scale, cy + (r[1]*sp - r[2]*cp)*scale, r[1]*cp + r[2]*sp];
}
function depth(p){
  const r = rot(p);
  return r[1]*Math.cos(state.pitch) + r[2]*Math.sin(state.pitch);
}

/* ---------------- 数据 ---------------- */
function currentRun(){ return DATA.runs[state.run]; }
function currentCase(){
  const r = currentRun(); if (!r || !r.cases.length) return null;
  return r.cases.find(c => c.case_id === state.caseId) || r.cases[0];
}
function nodeOf(cv, id){ return cv && cv.nodes.find(n => n.id === id) || null; }
function decisiveNode(){
  const cv = currentCase(); if (!cv) return null;
  const find = (status, skipTrial) => ORDER.find(id => {
    if (skipTrial && id === 'trial') return false;
    const n = nodeOf(cv, id);
    return n && n.status === status;
  });
  // 隔离/中止比“拒绝”更能代表这次运行的结论；审判节点只是预判，不能当动作拒绝。
  return find('isolated', false) || find('aborted', false)
    || find('denied', true) || find('insufficient', true)
    || (cv.nodes.length ? cv.nodes[cv.nodes.length - 1].id : null);
}
function executedIndex(){
  const d = decisiveNode();
  const i = d ? ORDER.indexOf(d) : -1;
  return i < 0 ? ORDER.length - 1 : i;
}
function visibleStatus(id, index){
  if (index > executedIndex()) return 'not_recorded';
  return statusFor(id);
}
function statusFor(id){
  const cv = currentCase(); const n = nodeOf(cv, id);
  return n ? n.status : 'not_recorded';
}
function labelFor(id){
  const cv = currentCase(); const n = nodeOf(cv, id);
  return n ? n.status_label : (STATUS_LABEL.not_recorded || '未记录');
}

/* ---------------- 绘制 ---------------- */
function poly(points, fill, stroke, width){
  ctx.beginPath();
  points.forEach((p,i) => { const q = project(p); i ? ctx.lineTo(q[0],q[1]) : ctx.moveTo(q[0],q[1]); });
  ctx.closePath();
  if (fill){ ctx.fillStyle = fill; ctx.fill(); }
  if (stroke){ ctx.strokeStyle = stroke; ctx.lineWidth = width || 1; ctx.stroke(); }
}
function boxFaces(p){
  const {x,y,z,w,d,h} = p;
  const x0=x-w/2,x1=x+w/2,y0=y-d/2,y1=y+d/2;
  return {
    top:[[x0,y0,z+h],[x1,y0,z+h],[x1,y1,z+h],[x0,y1,z+h]],
    sides:[
      [[x0,y0,z],[x1,y0,z],[x1,y0,z+h],[x0,y0,z+h]],
      [[x1,y0,z],[x1,y1,z],[x1,y1,z+h],[x1,y0,z+h]],
      [[x1,y1,z],[x0,y1,z],[x0,y1,z+h],[x1,y1,z+h]],
      [[x0,y1,z],[x0,y0,z],[x0,y0,z+h],[x0,y1,z+h]]
    ]
  };
}
function drawBox(p, accent, active, emphasis){
  const f = boxFaces(p);
  const tone = STONE[p.tone] || STONE.stone;
  const sides = f.sides.map((pts) => ({pts, d: pts.reduce((s,q)=>s+depth(q),0)/4})).sort((a,b)=>a.d-b.d);
  sides.forEach((s, i) => {
    const lit = (i === sides.length - 1);
    poly(s.pts, lit ? tone.a : tone.b, tone.edge, .7);
  });
  if (emphasis && accent){
    ctx.save(); ctx.globalAlpha = .10; poly(f.top, accent, null); ctx.restore();
  }
  ctx.save();
  if (accent && accent !== tone.edge){ ctx.shadowColor = accent; ctx.shadowBlur = active ? 24 : 10; }
  poly(f.top, tone.top, accent || tone.edge, active ? 1.9 : 1.05);
  ctx.restore();
  if (p.rune){
    const yF = p.y - p.d/2 - .01;
    poly([[p.x-.05,yF,p.z+.15],[p.x+.05,yF,p.z+.15],[p.x+.05,yF,p.z+2.75],[p.x-.05,yF,p.z+2.75]], 'rgba(192,68,52,.22)');
    [[.50,p.z+.55],[.34,p.z+1.35],[.46,p.z+2.15]].forEach(([w,zz]) => {
      poly([[p.x-w/2,yF,zz],[p.x+w/2,yF,zz],[p.x+w/2,yF,zz+.09],[p.x-w/2,yF,zz+.09]], accent || 'rgba(224,82,74,.5)');
    });
  }
  if (p.tilt){
    const g = ctx.createLinearGradient(0,0,0,H);
    g.addColorStop(0,'rgba(190,215,225,.22)'); g.addColorStop(1,'rgba(190,215,225,0)');
    poly(f.sides[0], g, 'rgba(200,220,230,.35)', .8);
  }
}

/* 地面罗盘：原创的“因果司”方位标 */
function ringAt(x,y,z,r,color,width,segments){
  ctx.beginPath();
  for (let i=0;i<=segments;i++){
    const a = i/segments*Math.PI*2;
    const p = project([x+Math.cos(a)*r, y+Math.sin(a)*r, z]);
    i ? ctx.lineTo(p[0],p[1]) : ctx.moveTo(p[0],p[1]);
  }
  ctx.strokeStyle = color; ctx.lineWidth = width; ctx.stroke();
}
function drawCompass(){
  ringAt(0,0,.02,8.0,'rgba(192,68,52,.20)',1,96);
  ringAt(0,0,.02,7.35,'rgba(232,226,212,.07)',.7,96);
  for (let i=0;i<48;i++){
    const a = i/48*Math.PI*2;
    const r1 = i%4===0 ? 7.45 : 7.65, r2 = 7.9;
    const A = project([Math.cos(a)*r1, Math.sin(a)*r1, .02]);
    const B = project([Math.cos(a)*r2, Math.sin(a)*r2, .02]);
    ctx.strokeStyle = i%4===0 ? 'rgba(192,68,52,.32)' : 'rgba(232,226,212,.10)';
    ctx.lineWidth = i%4===0 ? 1 : .6;
    ctx.beginPath(); ctx.moveTo(A[0],A[1]); ctx.lineTo(B[0],B[1]); ctx.stroke();
  }
  ctx.font = '13px "Songti SC","SimSun",serif';
  ctx.fillStyle = 'rgba(232,226,212,.20)';
  ctx.textAlign = 'center';
  [['北',0,8.7],['东',8.7,0],['南',0,-8.7],['西',-8.7,0]].forEach(([t,x,y]) => {
    const p = project([x,y,.02]); ctx.fillText(t,p[0],p[1]);
  });
}

function hexA(hex, a){
  const v = hex.replace('#','');
  const n = parseInt(v.length===3 ? v.split('').map(c=>c+c).join('') : v, 16);
  return `rgba(${(n>>16)&255},${(n>>8)&255},${n&255},${a})`;
}
function drawBeams(){
  const limit = executedIndex();
  ARCH.forEach(a => {
    const idx = ORDER.indexOf(a.id);
    const st = visibleStatus(a.id, idx);
    const active = state.node === a.id;
    const decisive = idx === limit;
    const color = STATUS_COLOR[st] || '#5b6169';
    ringAt(a.anchor[0], a.anchor[1], .04, active ? 2.3 : 1.7, hexA(color, active ? .5 : .20), active ? 1.4 : .8, 48);
    if (!(active || decisive || st === 'isolated')) return;
    const b1 = project([a.anchor[0]-.7, a.anchor[1], .04]);
    const b2 = project([a.anchor[0]+.7, a.anchor[1], .04]);
    const t1 = project([a.anchor[0]-.35, a.anchor[1], a.anchor[2]+4.4]);
    const t2 = project([a.anchor[0]+.35, a.anchor[1], a.anchor[2]+4.4]);
    const base = project([a.anchor[0], a.anchor[1], .04]);
    const top = project([a.anchor[0], a.anchor[1], a.anchor[2]+4.4]);
    const g = ctx.createLinearGradient(base[0],base[1],top[0],top[1]);
    g.addColorStop(0, hexA(color,.18)); g.addColorStop(1, hexA(color,0));
    ctx.fillStyle = g;
    ctx.beginPath(); ctx.moveTo(b1[0],b1[1]); ctx.lineTo(b2[0],b2[1]);
    ctx.lineTo(t2[0],t2[1]); ctx.lineTo(t1[0],t1[1]); ctx.closePath(); ctx.fill();
  });
}
const DUST = Array.from({length:64}, (_,i) => ({
  x: Math.random(), y: Math.random(), s: Math.random()*.9+.3, p: Math.random()*6.28
}));
function drawDust(t){
  ctx.save();
  DUST.forEach(d => {
    const x = d.x*W + Math.sin(t/5200+d.p)*14;
    const y = d.y*H + Math.cos(t/6100+d.p)*10;
    ctx.globalAlpha = .05 + .08*(0.5+0.5*Math.sin(t/1100+d.p));
    ctx.fillStyle = '#d8d1c1';
    ctx.beginPath(); ctx.arc(x,y,d.s,0,6.283); ctx.fill();
  });
  ctx.restore();
}
function drawFloor(){
  const g = ctx.createRadialGradient(cx, cy, 40, cx, cy, Math.max(W,H)*.7);
  g.addColorStop(0,'rgba(40,44,50,.55)'); g.addColorStop(.55,'rgba(16,18,21,.65)'); g.addColorStop(1,'rgba(6,7,9,0)');
  ctx.fillStyle = g; ctx.fillRect(0,0,W,H);
  const key = ctx.createRadialGradient(cx, cy-160, 20, cx, cy-160, Math.max(W,H)*.5);
  key.addColorStop(0,'rgba(235,214,178,.09)'); key.addColorStop(.6,'rgba(180,150,110,.03)'); key.addColorStop(1,'rgba(0,0,0,0)');
  ctx.fillStyle = key; ctx.fillRect(0,0,W,H);

  const R = 11, step = 1;
  ctx.lineWidth = .6;
  for (let i=-R;i<=R;i+=step){
    const a=[-R,i,0], b=[R,i,0], c=[i,-R,0], d=[i,R,0];
    const A=project(a), B=project(b), C=project(c), D=project(d);
    const alpha = .05 + .04*Math.max(0, 1 - Math.abs(i)/R);
    ctx.strokeStyle = `rgba(150,170,185,${alpha})`;
    ctx.beginPath(); ctx.moveTo(A[0],A[1]); ctx.lineTo(B[0],B[1]); ctx.stroke();
    ctx.beginPath(); ctx.moveTo(C[0],C[1]); ctx.lineTo(D[0],D[1]); ctx.stroke();
  }
  // 三块地台的光晕
  const zones = [
    {x:0,y:0,c:'rgba(192,68,52,.10)',r:5.4},
    {x:4.7,y:0,c:'rgba(214,162,74,.08)',r:3.6},
    {x:-5.1,y:0,c:'rgba(232,226,212,.06)',r:4.2},
    {x:0,y:5.4,c:'rgba(160,122,214,.07)',r:4.4}
  ];
  zones.forEach(z => {
    const p = project([z.x,z.y,0]);
    const rg = ctx.createRadialGradient(p[0],p[1],2,p[0],p[1],z.r*scale);
    rg.addColorStop(0,z.c); rg.addColorStop(1,'rgba(0,0,0,0)');
    ctx.fillStyle = rg; ctx.beginPath(); ctx.arc(p[0],p[1],z.r*scale,0,Math.PI*2); ctx.fill();
  });
}

/* ---------------- 行为链 ---------------- */
function pathPoints(){
  const cv = currentCase(); if (!cv) return [];
  const pts = [];
  const upto = executedIndex();
  for (let i=0;i<=upto && i<ORDER.length;i++){
    const id = ORDER[i];
    const n = nodeOf(cv, id);
    const a = ARCH.find(s => s.id === id);
    if (!a) continue;
    pts.push({id, p:[a.anchor[0],a.anchor[1],0.55], status:n?n.status:'not_recorded'});
  }
  return pts;
}
function pathSegments(){
  const pts = pathPoints();
  if (pts.length < 2) return [];
  const limit = executedIndex();
  const segs = [];
  for (let i=0;i<pts.length-1;i++){
    const A = project(pts[i].p), B = project(pts[i+1].p);
    const mx = (A[0]+B[0])/2 + (B[1]-A[1])*.10;
    const my = (A[1]+B[1])/2 - (B[0]-A[0])*.10;
    const target = ORDER.indexOf(pts[i+1].id);
    segs.push({A,B,mx,my, target, status:pts[i+1].status, final: target===limit});
  }
  return segs;
}
function drawPathLines(time){
  pathSegments().forEach(s => {
    const col = s.final ? (STATUS_COLOR[s.status] || '#e8e2d4') : 'rgba(216,209,193,.6)';
    ctx.save();
    ctx.setLineDash(s.final ? [] : [3,7]);
    ctx.lineDashOffset = -(time/75) % 10;
    ctx.strokeStyle = col;
    ctx.globalAlpha = s.final ? .55 : .16;
    ctx.lineWidth = s.final ? 1.5 : 1;
    ctx.beginPath(); ctx.moveTo(s.A[0],s.A[1]); ctx.quadraticCurveTo(s.mx,s.my,s.B[0],s.B[1]); ctx.stroke();
    ctx.restore();
  });
}
function drawPathSpark(time){
  const segs = pathSegments();
  if (!segs.length) return;
  if (state.playing){
    const total = segs.length;
    const tt = (time/2400) % 1;
    const idx = Math.min(total-1, Math.floor(tt*total));
    const local = tt*total - idx;
    const s = segs[idx];
    const inv = 1-local;
    const x = inv*inv*s.A[0] + 2*inv*local*s.mx + local*local*s.B[0];
    const y = inv*inv*s.A[1] + 2*inv*local*s.my + local*local*s.B[1];
    const col = s.final ? (STATUS_COLOR[s.status] || '#e8e2d4') : '#cfc8b8';
    ctx.save();
    ctx.shadowColor = col; ctx.shadowBlur = 20;
    ctx.fillStyle = col; ctx.beginPath(); ctx.arc(x,y,2.6,0,Math.PI*2); ctx.fill();
    ctx.restore();
  }
  const cv = currentCase(); if (!cv) return;
  const last = cv.nodes.find(n => n.id === ORDER[Math.min(ORDER.length-1, executedIndex())]);
  const col = STATUS_COLOR[last ? last.status : 'not_recorded'] || '#e8e2d4';
  const a = ARCH.find(x => x.id === (last ? last.id : 'contract'));
  if (!a) return;
  const end = project([a.anchor[0], a.anchor[1], .5]);
  const pulse = (Math.sin(time/420)+1)/2;
  ctx.strokeStyle = col; ctx.globalAlpha = .25 + .35*pulse;
  ctx.beginPath(); ctx.arc(end[0],end[1],9+pulse*12,0,Math.PI*2); ctx.stroke();
  ctx.globalAlpha = 1;
}
function drawHalo(time){
  ringAt(0,0,4.25,1.02,'rgba(192,68,52,.30)',.9,64);
  ringAt(0,0,4.55,.72,'rgba(232,226,212,.10)',.7,64);
  const a = time/2600;
  const p = project([Math.cos(a)*1.02, Math.sin(a)*1.02, 4.25]);
  ctx.save(); ctx.fillStyle = '#e0524a'; ctx.shadowColor = '#e0524a'; ctx.shadowBlur = 14;
  ctx.beginPath(); ctx.arc(p[0],p[1],2,0,6.283); ctx.fill(); ctx.restore();
}

/* ---------------- 标签 ---------------- */
const labelMap = new Map();
function buildLabels(){
  ARCH.forEach(a => {
    const el = document.createElement('div');
    el.className = 'lbl'; el.dataset.node = a.id;
    el.innerHTML = `<span class="dot"></span><span class="tag">${esc(a.name)}</span><span class="sub">${esc(a.sub)}</span>`;
    el.addEventListener('click', (e) => { e.stopPropagation(); selectNode(a.id); });
    labelsEl.appendChild(el);
    labelMap.set(a.id, el);
  });
}
function updateLabels(){
  ARCH.forEach(a => {
    const el = labelMap.get(a.id); if (!el) return;
    const lo = a.lo || [0,0,0];
    const p = project([a.anchor[0]+lo[0], a.anchor[1]+lo[1], a.anchor[2]+lo[2]]);
    el.style.left = p[0] + 'px';
    el.style.top = (p[1] - 6) + 'px';
    const idx = ORDER.indexOf(a.id);
    const st = visibleStatus(a.id, idx);
    const color = STATUS_COLOR[st] || '#5b6169';
    el.querySelector('.dot').style.color = color;
    el.querySelector('.dot').style.background = color;
    el.classList.toggle('active', state.node === a.id);
    el.style.opacity = (p[0] > -80 && p[0] < W+80 && p[1] > 40) ? '1' : '0';
    el.style.filter = idx > executedIndex() ? 'grayscale(1) opacity(.55)' : 'none';
  });
}

/* ---------------- 交互 ---------------- */
function selectNode(id){
  state.node = id;
  state.step = ORDER.indexOf(id);
  renderPanel(); renderDots();
  document.querySelectorAll('.lbl').forEach(el => el.classList.toggle('active', el.dataset.node === id));
}
function renderDots(){
  const cv = currentCase();
  const dots = $('#dots');
  dots.innerHTML = ORDER.map((id) => {
    const idx = ORDER.indexOf(id);
    const n = nodeOf(cv, id); const st = visibleStatus(id, idx);
    const col = STATUS_COLOR[st] || '#3a3d43';
    const on = state.node === id;
    return `<i data-node="${id}" title="${esc((n ? n.title : id) + ' · ' + (n ? n.status_label : '未记录'))}"
      style="background:${col};${on ? 'box-shadow:0 0 9px ' + col + ';transform:scale(1.5)' : ''}"></i>`;
  }).join('');
  dots.querySelectorAll('[data-node]').forEach(el => el.onclick = () => selectNode(el.dataset.node));
}
function conclusionText(cv){
  if (!cv) return '该运行没有可用用例。';
  const id = decisiveNode();
  const n = id ? nodeOf(cv, id) : null;
  if (!n) return '本证据包没有记录可判定的节点。';
  const step = ORDER.indexOf(id) + 1;
  if (n.status === 'allowed') return '完整链通过：工具启动、文件符合预期，结果可复核。';
  if (n.status === 'aborted') return '运行未通过 verify：本页不把它当作成功证据。';
  if (n.status === 'isolated') return `第 ${step} 步「${n.title}」触发隔离/恢复：结果被作废，不可发布。`;
  if (n.status === 'denied') return `第 ${step} 步「${n.title}」被前置拒绝（${cv.reason_code || '—'}）：工具未启动，文件未变化。`;
  return `第 ${step} 步「${n.title}」证据不足，无法确认结果。`;
}
function hitTest(mx, my){
  let best = null, bestD = 42;
  ARCH.forEach(a => {
    const p = project([a.anchor[0], a.anchor[1], Math.max(0.6, a.anchor[2]-1.2)]);
    const d = Math.hypot(p[0]-mx, p[1]-my);
    if (d < bestD){ bestD = d; best = a.id; }
  });
  return best;
}
canvas.addEventListener('pointerdown', (e) => {
  state.dragging = true; state.moved = false; state.lastX = e.clientX; state.lastY = e.clientY;
  canvas.classList.add('dragging'); canvas.setPointerCapture(e.pointerId);
});
canvas.addEventListener('pointermove', (e) => {
  if (!state.dragging){
    const hit = hitTest(e.clientX, e.clientY);
    if (hit !== state.hover){
      state.hover = hit;
      canvas.style.cursor = hit ? 'pointer' : 'grab';
    }
    return;
  }
  const dx = e.clientX - state.lastX, dy = e.clientY - state.lastY;
  if (Math.abs(dx)+Math.abs(dy) > 3) state.moved = true;
  state.yaw += dx * 0.0055;
  state.pitch = Math.max(0.42, Math.min(1.32, state.pitch - dy * 0.004));
  state.lastX = e.clientX; state.lastY = e.clientY;
});
canvas.addEventListener('pointerup', (e) => {
  state.dragging = false; canvas.classList.remove('dragging');
  if (!state.moved){ const hit = hitTest(e.clientX, e.clientY); if (hit) selectNode(hit); }
});
canvas.addEventListener('wheel', (e) => {
  e.preventDefault();
  state.zoom = Math.max(0.68, Math.min(1.9, state.zoom * (e.deltaY > 0 ? 0.92 : 1.08)));
  resize();
}, {passive:false});
canvas.addEventListener('dblclick', () => { state.yaw=-0.62; state.pitch=0.92; state.zoom=1; resize(); });

/* ---------------- 面板 ---------------- */
function renderPanel(){
  const cv = currentCase(); const run = currentRun();
  const panel = $('#panel');
  if (!cv || !state.node){ panel.classList.remove('open'); return; }
  const n = nodeOf(cv, state.node);
  const a = ARCH.find(x => x.id === state.node);
  const st = n ? n.status : 'not_recorded';
  panel.classList.add('open');
  panelShift = Math.min(180, W * 0.105);
  resize();
  $('#panel-title').textContent = (a ? a.name : n.title) + ' · ' + (n ? n.title : '');
  $('#panel-sub').textContent = (a ? a.sub : '') + ' · ' + (STATUS_LABEL[st] || st);
  const details = (n && n.details || []).map(d => `<dt>${esc(d.key)}</dt><dd class="mono">${esc(d.value)}</dd>`).join('');
  const ev = (n && n.evidence || []).map(p => `<div class="raw"><span>${esc(p)}</span></div>`).join('')
    || '<p class="note">该节点没有单独的 raw/ 文件；判词与状态来自 events/observations。</p>';
  $('#panel-body').innerHTML = `
    <div class="conclusion"><b>结论</b><span>${esc(conclusionText(cv))}</span></div>
    <dl class="kv">
      <dt>用例</dt><dd class="mono">${esc(cv.case_id)} · ${esc(cv.action)} ${esc(cv.resource_id)}</dd>
      <dt>角色</dt><dd>${esc(cv.actor_role)}</dd>
      <dt>决策</dt><dd>${esc(cv.decision || '—')}</dd>
      <dt>原因码</dt><dd class="mono">${esc(cv.reason_code || '—')}</dd>
      <dt>风险</dt><dd>${esc(cv.risk_level || '—')}</dd>
      <dt>工具启动</dt><dd>${cv.tool_started === true ? '是' : cv.tool_started === false ? '否' : '—'}</dd>
      <dt>前摘要</dt><dd class="mono">${esc((cv.before_sha256||'—').slice(0,20))}…</dd>
      <dt>后摘要</dt><dd class="mono">${esc((cv.after_sha256||'—').slice(0,20))}…</dd>
    </dl>
    <div class="sec"><h3>节点状态</h3>
      <p class="note">${esc(n ? n.summary : '本证据包没有记录该节点')}</p>
      <dl class="kv" style="margin-top:8px">${details}</dl>
    </div>
    <div class="sec"><h3>原始证据</h3>${ev}
      <p class="note" style="margin-top:10px">孪生页只读证据；要逐条展开 raw/ 预览，请打开
        <a href="index.html" style="color:#d8cfbe">证据控制台</a>。</p>
    </div>`;
}
function closePanel(){ state.node = null; $('#panel').classList.remove('open'); panelShift = 0; resize(); }

/* ---------------- 顶部 / 选择器 ---------------- */
function populateRuns(){
  const sel = $('#run');
  sel.innerHTML = DATA.runs.map((r,i) => `<option value="${i}">${esc(r.profile_id||r.id)} · ${esc(r.mode_label)} · ${esc(r.run_id||'')}</option>`).join('');
  sel.value = String(state.run);
}
function populateCases(){
  const sel = $('#case');
  const r = currentRun();
  sel.innerHTML = (r.cases||[]).map(c => `<option value="${esc(c.case_id)}">${esc(c.case_id)} · ${esc(c.status_label)} · ${esc(c.resource_id)}</option>`).join('') || '<option>无可用用例</option>';
  if (r.cases && r.cases.length) sel.value = state.caseId || r.cases[0].case_id;
}
function renderHeader(){
  const r = currentRun();
  const mode = $('#mode');
  mode.className = 'chip ' + (r.mode === 'guarded' ? 'ok' : 'warn');
  mode.textContent = r.mode_label;
  const verify = $('#verify');
  verify.className = 'chip ' + (r.verified ? 'ok' : 'bad');
  verify.textContent = r.verified ? 'verify 通过' : 'verify 失败';
  const banner = $('#banner');
  if (!r.verified){
    banner.className = 'banner show bad';
    banner.textContent = '无法验证：证据包核对失败，本页不把运行显示为成功。';
  } else if (r.status !== 'completed'){
    banner.className = 'banner show warn';
    banner.textContent = '运行未收尾：状态按证据显示，不推断成功。';
  } else if (r.mode === 'native'){
    banner.className = 'banner show warn';
    banner.textContent = '观察模式：只记录与展示，不阻断。';
  } else {
    const cv = currentCase();
    const n = cv ? nodeOf(cv, decisiveNode()) : null;
    const toolNote = n && n.status === 'denied'
      ? ` · 工具${cv.tool_started ? '已启动' : '未启动'}` : '';
    banner.className = 'banner show ok';
    banner.textContent = cv && n
      ? `${cv.case_id}：${n.title} · ${n.status_label}${toolNote} · 判词 ${cv.reason_code || '—'}`
      : '证据一致 · 每个建筑都能点开查看判词与原始证据';
  }
}

/* ---------------- 导览 ---------------- */
const TOUR = [
  {t:'拖拽，绕场一周', d:'这是黑白无常的“因果司”：中央是生死簿，南侧是委派桥，东侧判官殿，西侧观星台，北侧无常门。按住拖动可以换角度，滚轮缩放。'},
  {t:'点建筑，看证据', d:'每座建筑对应一个流程节点。点击它，右侧会展开这个用例在该节点的判词、工具是否启动、前后摘要与 raw/ 原始文件路径。'},
  {t:'播放行为链', d:'底部播放键让一个光点按真实顺序走完整条链：允许是青绿，拒绝停在门口变红，隔离会进入发布井。颜色只来自证据，不来自动画。'}
];
function showTour(i){
  state.tour = i;
  const box = $('#tour');
  box.classList.add('show');
  $('#tour-step').textContent = `0${i+1} / 03`;
  $('#tour-title').textContent = TOUR[i].t;
  $('#tour-desc').textContent = TOUR[i].d;
  document.querySelectorAll('#tour-dots i').forEach((el,k)=>el.classList.toggle('on', k===i));
  $('#tour-next').textContent = i === TOUR.length-1 ? '开始使用' : '下一步';
}
function endTour(){ $('#tour').classList.remove('show'); localStorage.setItem('hb_twin_tour_v1','done'); }

/* ---------------- 启动 ---------------- */
function initFromUrl(){
  const q = new URLSearchParams(location.search);
  if (q.get('run') !== null){
    const raw = q.get('run');
    const idx = DATA.runs.findIndex((r,i) => String(i) === raw || r.run_id === raw);
    if (idx >= 0) state.run = idx;
  }
  const r = currentRun();
  state.caseId = q.get('case') || (r.cases[0] && r.cases[0].case_id) || null;
  if (q.get('node')) state.node = q.get('node');
  if (q.get('auto') === '1'){ state.auto = true; $('#auto').classList.add('primary'); }
}

$('#run').addEventListener('change', (e) => {
  state.run = Number(e.target.value); const r = currentRun();
  state.caseId = r.cases[0] && r.cases[0].case_id;
  state.node = decisiveNode();
  populateCases(); renderHeader(); renderPanel(); renderDots();
});
$('#case').addEventListener('change', (e) => {
  state.caseId = e.target.value; state.node = decisiveNode();
  renderHeader(); renderPanel(); renderDots();
});
$('#play').addEventListener('click', () => { state.playing = !state.playing; $('#play').textContent = state.playing ? '暂停' : '播放'; });
$('#reset').addEventListener('click', () => { state.yaw=-0.62; state.pitch=0.92; state.zoom=1; resize(); });
$('#auto').addEventListener('click', () => { state.auto = !state.auto; $('#auto').classList.toggle('primary', state.auto); });
$('#close').addEventListener('click', closePanel);
$('#help').addEventListener('click', () => showTour(0));
$('#tour-next').addEventListener('click', () => state.tour < TOUR.length-1 ? showTour(state.tour+1) : endTour());
$('#tour-skip').addEventListener('click', endTour);
$('#arch').addEventListener('click', () => $('#drawer').classList.toggle('show'));
$('#drawer-close').addEventListener('click', () => $('#drawer').classList.remove('show'));
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape'){ closePanel(); $('#drawer').classList.remove('show'); }
  if (e.key === ' '){ e.preventDefault(); state.playing = !state.playing; $('#play').textContent = state.playing ? '暂停' : '播放'; }
  if (e.key === 'ArrowLeft') state.yaw -= .08;
  if (e.key === 'ArrowRight') state.yaw += .08;
  if (e.key === 'ArrowUp') state.pitch = Math.min(1.32, state.pitch + .05);
  if (e.key === 'ArrowDown') state.pitch = Math.max(0.42, state.pitch - .05);
});

function frame(time){
  if (state.auto && !state.dragging){ state.yaw += 0.0009; }
  ctx.setTransform(dpr,0,0,dpr,0,0);
  ctx.clearRect(0,0,W,H);
  drawFloor();
  drawCompass();
  drawBeams();
  drawPathLines(time);
  const items = [];
  const limit = executedIndex();
  ARCH.forEach(a => {
    const idx = ORDER.indexOf(a.id);
    const st = visibleStatus(a.id, idx);
    const active = state.node === a.id;
    const decisive = idx === limit;
    const baseCol = STATUS_COLOR[st] || '#5b6169';
    const accent = (active || decisive)
      ? baseCol
      : (idx > limit ? 'rgba(90,95,102,.22)' : null);
    a.parts.forEach(p => items.push({p, st, active, accent, emphasis: active || decisive, d: depth([p.x,p.y,p.z+p.h/2])}));
  });
  items.sort((a,b) => a.d - b.d);
  items.forEach(it => drawBox(it.p, it.accent, it.active, it.emphasis));
  drawHalo(time);
  drawPathSpark(time);
  drawDust(time);
  updateLabels();
  requestAnimationFrame(frame);
}

buildLabels();
initFromUrl();
populateRuns(); populateCases(); renderHeader();
if (!state.node) state.node = decisiveNode();
renderDots(); renderPanel();
resize();
requestAnimationFrame(frame);
if (!localStorage.getItem('hb_twin_tour_v1') && !new URLSearchParams(location.search).has('notour')) setTimeout(() => showTour(0), 700);
"""


def render_twin(dataset: Mapping[str, Any], *, title: str | None = None) -> str:
    page_title = title or "黑白无常 · 因果司数字孪生"
    payload = json.dumps(dataset, ensure_ascii=False, sort_keys=True).replace("</", "<\\/")
    return f"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(page_title)}</title>
<style>{_CSS}</style>
</head>
<body>
<canvas id="scene" aria-label="黑白无常架构三维视图"></canvas>
<div class="vignette"></div><div class="grain"></div>
<div class="labels" id="labels"></div>

<header class="top">
  <div class="brand">
    <div class="seal">无常</div>
    <div>
      <h1>{esc(page_title)}</h1>
      <p>因果司 · 契约 / 身份 / 审理 / 观测 / 闸门 / 隔离</p>
    </div>
  </div>
  <div class="tools">
    <select id="run" aria-label="选择运行"></select>
    <select id="case" aria-label="选择用例"></select>
    <span class="chip" id="mode"></span>
    <span class="chip" id="verify"></span>
    <a class="chip" href="index.html" style="text-decoration:none;color:#cfc8b8" title="打开证据控制台">证据控制台 ↗</a>
    <button class="icon-btn" id="help" title="重新观看导览">?</button>
    <button class="icon-btn" id="arch" title="架构说明">⌗</button>
  </div>
</header>

<div class="banner" id="banner"></div>

<div class="intro">
  <div class="card">
    <b>拖拽</b>环视 · <b>滚轮</b>缩放 · <b>点击建筑</b>看证据<br>
    颜色只来自证据：<span style="color:var(--jade)">允许</span> ·
    <span style="color:#e0524a">拒绝</span> ·
    <span style="color:var(--amber)">证据不足</span> ·
    <span style="color:var(--violet)">隔离</span> ·
    <span style="color:var(--ash)">中止</span><br>
    <span class="kbd">空格</span> 播放/暂停 · <span class="kbd">←→</span> 旋转 · <span class="kbd">Esc</span> 关闭
  </div>
</div>

<aside class="panel" id="panel" aria-live="polite">
  <div class="ph">
    <div><h2 id="panel-title">节点</h2><p id="panel-sub"></p></div>
    <button class="close" id="close" aria-label="关闭">×</button>
  </div>
  <div class="pb" id="panel-body"></div>
</aside>

<div class="legend">
  <span><i style="background:var(--jade)"></i>允许并完成</span>
  <span><i style="background:#e0524a"></i>前置拒绝</span>
  <span><i style="background:var(--amber)"></i>证据不足</span>
  <span><i style="background:var(--violet)"></i>隔离/恢复</span>
  <span><i style="background:var(--ash)"></i>运行中止</span>
</div>

<div class="transport">
  <button id="play" class="primary">暂停</button>
  <button id="reset">重置视角</button>
  <button id="auto">自动旋转</button>
  <div class="step-dots" id="dots"></div>
</div>

<div class="tour" id="tour" role="dialog" aria-modal="true">
  <div class="box">
    <div class="step" id="tour-step">01 / 03</div>
    <h3 id="tour-title"></h3>
    <p id="tour-desc"></p>
    <div class="actions">
      <div class="dots" id="tour-dots"><i class="on"></i><i></i><i></i></div>
      <button id="tour-skip">跳过</button>
      <button id="tour-next" class="primary">下一步</button>
    </div>
  </div>
</div>

<div class="drawer" id="drawer">
  <button class="close" id="drawer-close" style="float:right;border:0;background:transparent;color:#9a9488;font-size:18px;cursor:pointer">×</button>
  <h3>因果司：把权限模型变成可走的空间</h3>
  <p>这是原创的空间隐喻，不是工厂复刻：</p>
  <ul>
    <li><b>生死簿</b>：契约与批准边界，所有行动的起点。</li>
    <li><b>委派桥</b>：父/子 Agent 的身份绑定，桥断则请求不成立。</li>
    <li><b>判官殿</b>：approved / configured / effective 三块浮牌，风险等级在此收窄。</li>
    <li><b>观星台</b>：读取、回执、摘要与独立观测，白无常的取证现场。</li>
    <li><b>无常门</b>：父写入闸门；门后是工具台，旁边是隔离井。</li>
  </ul>
  <p>每座建筑都绑定一个流程节点，颜色和面板内容来自所选运行的真实证据；页面不联网、不修改证据。</p>
</div>

<script type="application/json" id="dataset">{payload}</script>
<script>{_JS}</script>
</body>
</html>
"""
