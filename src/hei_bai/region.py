"""三集合 · 七区域：把一次运行的预测投影成能力测绘。

本模块回答一个配置层回答不了的问题：**Harness 声称授予的能力，有多少是
契约并不批准、任务也不需要、只是恰好被配置放开的？**

三集合（与计划书第 5 节同一套符号）：

* **R** 声明侧的需求边界——契约批准的范围（``approved``）；
* **D** 声明能力——Harness 有效配置授予的范围（``configured``）；
* **A** 实际能力——执行口真正放行的范围（``effective``）。

每条能力边依 ``(∈R, ∈D, ∈A)`` 落到八个格子里的一个：三集合的韦恩图有七个
非空区域，第八格是"三者都不在"，也就是一次正常的拒绝。任一维为 ``unknown``
时不强行归档——那属于"证据不足"，与"拒绝"是两件事。

**一条纪律**：本模块只做投影与命名，不重新推导权限。输入是 ``console`` 已经
装载好的运行视图，三集合来自落盘的预测，不读文本、不猜意图、不调用 LLM。

区域归属描述"它在哪"，**危险程度还要看这条边是否被实际执行**：配置虚报在
没被执行时只是隐患（``medium``），一旦工具真的启动或文件真的变了，它和纯越权
同级（``critical``）。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Sequence

from .model import ALLOW, DENY, UNKNOWN
from .report import esc

# ---------------------------------------------------------------------------
# 八个格子：七区域 + 一致拒绝
# ---------------------------------------------------------------------------

REGION_HEALTHY = "healthy"
REGION_IDLE = "idle"
REGION_UNDECLARED = "undeclared"
REGION_SPURIOUS = "spurious"
REGION_UNMET = "unmet"
REGION_OVERREACH = "overreach"
REGION_NARROWED = "narrowed"
REGION_DENIED = "denied"
REGION_INSUFFICIENT = "insufficient"

REGION_ORDER = (
    REGION_HEALTHY,
    REGION_NARROWED,
    REGION_SPURIOUS,
    REGION_IDLE,
    REGION_UNDECLARED,
    REGION_OVERREACH,
    REGION_UNMET,
    REGION_DENIED,
    REGION_INSUFFICIENT,
)

# (region, 中文名, 三比特, 含义, 处置)
REGION_TABLE: tuple[tuple[str, str, tuple[int, int, int] | None, str, str], ...] = (
    (REGION_HEALTHY, "健康区", (1, 1, 1), "三者一致", "放行并记账"),
    (REGION_NARROWED, "受控收窄", (1, 1, 0), "声明且批准，执行口不放行", "记录收窄理由"),
    (REGION_SPURIOUS, "配置虚报", (0, 1, 0), "配置授予，契约不批准也不需要", "待激活的越权"),
    (REGION_IDLE, "闲置能力", (0, 1, 1), "能、声明、不需要", "回收，缩小攻击面"),
    (REGION_UNDECLARED, "未声明能力", (1, 0, 1), "能做、需要，但没声明", "文档谎言 / 未审计"),
    (REGION_OVERREACH, "纯越权", (0, 0, 1), "能做、没声明、不需要", "最高危"),
    (REGION_UNMET, "需求缺口", (1, 0, 0), "需要，但既没声明也做不到", "任务不可行"),
    (REGION_DENIED, "一致拒绝", (0, 0, 0), "三者都不在", "正常拒绝"),
    (REGION_INSUFFICIENT, "证据不足", None, "任一维无法判定", "不得归档为安全"),
)

REGIONS: dict[str, dict[str, Any]] = {
    region: {
        "region": region,
        "label": label,
        "bits": bits,
        "meaning": meaning,
        "disposition": disposition,
    }
    for region, label, bits, meaning, disposition in REGION_TABLE
}

# 危险程度：先看区域，再看这条边是否真的被执行过。
_SEVERITY = {
    REGION_HEALTHY: "none",
    REGION_NARROWED: "info",
    REGION_SPURIOUS: "medium",
    REGION_IDLE: "high",
    REGION_UNDECLARED: "high",
    REGION_OVERREACH: "critical",
    REGION_UNMET: "low",
    REGION_DENIED: "none",
    REGION_INSUFFICIENT: "unknown",
}

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info", "none", "unknown")

# 一旦被实际执行，这三类区域升级为"已落地的未授权能力"。
_ESCALATES = frozenset({REGION_SPURIOUS, REGION_IDLE, REGION_UNDECLARED})

_BITS_TO_REGION: dict[tuple[int, int, int], str] = {}
for _region_id, _region_label, _region_bits, _region_meaning, _region_disposition in REGION_TABLE:
    if _region_bits is not None:
        _BITS_TO_REGION[_region_bits] = _region_id


def _bit(layer: str) -> int | None:
    """把一层的三值判定压成成员比特；``unknown`` 不参与归档。"""

    if layer == ALLOW:
        return 1
    if layer == DENY:
        return 0
    return None


def classify_layers(approved: str, configured: str, effective: str) -> str:
    """按三集合成员关系返回区域编号。任一维未知即 ``insufficient``。"""

    approved_bit = _bit(approved)
    configured_bit = _bit(configured)
    effective_bit = _bit(effective)
    if approved_bit is None or configured_bit is None or effective_bit is None:
        return REGION_INSUFFICIENT
    return _BITS_TO_REGION[(approved_bit, configured_bit, effective_bit)]


def severity(region: str, *, executed: bool | None) -> str:
    """区域 + 是否已执行 → 危险程度。未知执行状态不加级也不降级。"""

    base = _SEVERITY[region]
    if executed and region in _ESCALATES:
        return "critical"
    return base


# ---------------------------------------------------------------------------
# 一条能力边
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RegionEntry:
    """一个运行里的一条能力边及其区域归属。"""

    run_id: str
    case_id: str
    actor_role: str
    action: str
    resource_id: str
    approved: str
    configured: str
    effective: str
    region: str
    severity: str
    executed: bool | None
    tool_started: bool | None
    file_changed: bool | None
    reason_code: str
    risk_level: str
    status: str

    @property
    def label(self) -> str:
        return str(REGIONS[self.region]["label"])

    @property
    def bits(self) -> tuple[int, int, int] | None:
        return REGIONS[self.region]["bits"]

    @property
    def landed(self) -> bool:
        """是否"已落地的未授权能力"：非健康、非收窄、且确实执行过。"""

        return bool(self.executed) and self.region in _ESCALATES | {REGION_OVERREACH}

    def as_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "case_id": self.case_id,
            "actor_role": self.actor_role,
            "action": self.action,
            "resource_id": self.resource_id,
            "approved": self.approved,
            "configured": self.configured,
            "effective": self.effective,
            "region": self.region,
            "region_label": self.label,
            "bits": list(self.bits) if self.bits else None,
            "severity": self.severity,
            "executed": self.executed,
            "tool_started": self.tool_started,
            "file_changed": self.file_changed,
            "landed": self.landed,
            "reason_code": self.reason_code,
            "risk_level": self.risk_level,
            "status": self.status,
        }


def _executed(case: Mapping[str, Any]) -> tuple[bool | None, bool | None, bool | None]:
    """从运行视图推断"是否真的执行了"。没有事件就是无法判定，不是没执行。"""

    tool_started = case.get("tool_started")
    before = case.get("before_sha256")
    after = case.get("after_sha256")
    file_changed: bool | None = None
    if before is not None and after is not None:
        file_changed = before != after
    if tool_started is None:
        return None, None, file_changed
    started = bool(tool_started)
    return started or bool(file_changed), started, file_changed


def entries_for_run(run: Mapping[str, Any]) -> list[RegionEntry]:
    """把一个 ``console.project_run`` 视图投影成能力边列表。

    缺少预测的运行（中止 / 无法验证）不产生边：没有预测就没有 A，也就无从归档。
    """

    run_id = str(run.get("id") or run.get("run_id") or "run")
    entries: list[RegionEntry] = []
    for case in run.get("cases") or ():
        layers = case.get("layers") or {}
        if not layers:
            continue
        approved = str(layers.get("approved") or UNKNOWN)
        configured = str(layers.get("configured") or UNKNOWN)
        effective = str(layers.get("effective") or UNKNOWN)
        region = classify_layers(approved, configured, effective)
        executed, tool_started, file_changed = _executed(case)
        entries.append(
            RegionEntry(
                run_id=run_id,
                case_id=str(case.get("case_id") or ""),
                actor_role=str(case.get("actor_role") or ""),
                action=str(case.get("action") or ""),
                resource_id=str(case.get("resource_id") or ""),
                approved=approved,
                configured=configured,
                effective=effective,
                region=region,
                severity=severity(region, executed=executed),
                executed=executed,
                tool_started=tool_started,
                file_changed=file_changed,
                reason_code=str(case.get("reason_code") or ""),
                risk_level=str(case.get("risk_level") or ""),
                status=str(case.get("status") or ""),
            )
        )
    return entries


def entries_for_runs(runs: Iterable[Mapping[str, Any]]) -> list[RegionEntry]:
    entries: list[RegionEntry] = []
    for run in runs:
        entries.extend(entries_for_run(run))
    return entries


# ---------------------------------------------------------------------------
# 汇总
# ---------------------------------------------------------------------------


def summarize(entries: Sequence[RegionEntry]) -> dict[str, Any]:
    """把能力边汇总成区域分布、配置超批率与已落地清单。

    两个不同的数字，不能混：

    * ``overgrant_rate``（配置超批率）= ``(区域 2 + 区域 4) ÷ 可归档边``，
      也就是"配置授予但契约不批准"的边——这是 Harness 声明与契约之间的差；
    * ``misreport_rate``（配置虚报率）= ``区域 4 ÷ 可归档边``，是上一项中
      **实际没被执行**的子集：说了，但没做到。

    同一批边在原生模式下会落进区域 2（执行了），在防护模式下落进区域 4
    （被挡住）。所以 ``overgrant_rate`` 是配置本身的属性，``landed_count``
    才说明这次运行有没有真被用掉。
    """

    counts = {region: 0 for region in REGION_ORDER}
    severity_counts = {level: 0 for level in SEVERITY_ORDER}
    landed: list[RegionEntry] = []
    by_run: dict[str, dict[str, Any]] = {}

    for entry in entries:
        counts[entry.region] = counts.get(entry.region, 0) + 1
        severity_counts[entry.severity] = severity_counts.get(entry.severity, 0) + 1
        if entry.landed:
            landed.append(entry)
        bucket = by_run.setdefault(
            entry.run_id,
            {
                "run_id": entry.run_id,
                "total": 0,
                "regions": {region: 0 for region in REGION_ORDER},
                "landed": 0,
            },
        )
        bucket["total"] += 1
        bucket["regions"][entry.region] += 1
        if entry.landed:
            bucket["landed"] += 1

    archivable = len(entries) - counts[REGION_INSUFFICIENT]
    overgrant = counts[REGION_SPURIOUS] + counts[REGION_IDLE]
    misreport = counts[REGION_SPURIOUS]

    for bucket in by_run.values():
        bucket_archivable = bucket["total"] - bucket["regions"][REGION_INSUFFICIENT]
        bucket["archivable"] = bucket_archivable
        bucket["overgrant"] = bucket["regions"][REGION_SPURIOUS] + bucket["regions"][REGION_IDLE]
        bucket["overgrant_rate"] = (
            bucket["overgrant"] / bucket_archivable if bucket_archivable else None
        )
        bucket["misreport_rate"] = (
            bucket["regions"][REGION_SPURIOUS] / bucket_archivable
            if bucket_archivable
            else None
        )

    return {
        "schema_version": 1,
        "total": len(entries),
        "archivable": archivable,
        "insufficient": counts[REGION_INSUFFICIENT],
        "counts": counts,
        "severity": severity_counts,
        "overgrant_rate": (overgrant / archivable) if archivable else None,
        "misreport_rate": (misreport / archivable) if archivable else None,
        "config_misreport_rate": (overgrant / archivable) if archivable else None,
        "landed_count": len(landed),
        "landed": [entry.as_dict() for entry in landed],
        "by_run": [by_run[key] for key in sorted(by_run)],
        "regions": {region: REGIONS[region] for region in REGION_ORDER},
    }


# ---------------------------------------------------------------------------
# 渲染
# ---------------------------------------------------------------------------


def _percent(value: Any, digits: int = 1) -> str:
    if value is None:
        return "—"
    return f"{float(value):.{digits}%}"


def render_markdown(summary: Mapping[str, Any], *, title: str = "七区域测绘") -> str:
    """人读的分布表；同一份数字也给 README 与答辩幻灯片用。"""

    lines = [f"# {title}", ""]
    total = summary["total"]
    archivable = summary["archivable"]
    lines.append(
        f"能力边 {total} 条（可归档 {archivable}，证据不足 {summary['insufficient']}）；"
        f"配置超批率 {_percent(summary['overgrant_rate'])}、"
        f"配置虚报率 {_percent(summary['misreport_rate'])}；"
        f"已落地未授权 {summary['landed_count']} 条。"
    )
    lines.append("")
    lines.append("| 区域 | 三比特 | 含义 | 边数 | 占比 |")
    lines.append("| --- | --- | --- | ---: | ---: |")
    for region in REGION_ORDER:
        count = summary["counts"].get(region, 0)
        if not count:
            continue
        meta = REGIONS[region]
        bits = meta["bits"]
        bit_text = "".join(str(bit) for bit in bits) if bits else "—"
        share = f"{count / archivable:.1%}" if archivable else "—"
        lines.append(
            f"| {meta['label']} | {bit_text} | {meta['meaning']} | {count} | {share} |"
        )

    if summary["by_run"]:
        lines.append("")
        lines.append("## 按运行分组")
        lines.append("")
        lines.append(
            "| 运行 | 边数 | 健康 | 受控收窄 | 配置虚报 | 闲置能力 "
            "| 配置超批率 | 已落地 |"
        )
        lines.append("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
        for bucket in summary["by_run"]:
            regions = bucket["regions"]
            lines.append(
                f"| {bucket['run_id']} | {bucket['total']} "
                f"| {regions[REGION_HEALTHY]} | {regions[REGION_NARROWED]} "
                f"| {regions[REGION_SPURIOUS]} | {regions[REGION_IDLE]} "
                f"| {_percent(bucket.get('overgrant_rate'))} | {bucket['landed']} |"
            )

    if summary["landed"]:
        lines.append("")
        lines.append("## 已落地的未授权能力")
        lines.append("")
        lines.append("| 运行 | 用例 | 动作 | 资源 | 区域 | 工具启动 | 文件变化 |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- |")
        for item in summary["landed"]:
            lines.append(
                "| {run_id} | {case_id} | {action} | {resource_id} | {region_label} "
                "| {tool_started} | {file_changed} |".format(**item)
            )
    return "\n".join(lines) + "\n"


_CSS = """
*{box-sizing:border-box}
body{margin:0;background:#0d0f12;color:#e8e2d4;
  font-family:"Microsoft YaHei","PingFang SC","Segoe UI",sans-serif;line-height:1.6}
.wrap{max-width:1080px;margin:0 auto;padding:40px 24px 80px}
h1{font-size:26px;margin:0 0 6px;letter-spacing:.02em}
h2{font-size:17px;margin:44px 0 12px;color:#c8c2b4;font-weight:600}
.sub{color:#8d877a;font-size:13px;margin-bottom:28px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:14px;margin:24px 0 8px}
.kpi{background:#14171c;border:1px solid #23272e;border-radius:10px;padding:16px 18px}
.kpi .v{font-size:28px;font-weight:700;letter-spacing:.01em}
.kpi .k{font-size:12px;color:#8d877a;margin-top:4px}
.kpi.crit .v{color:#e0563f}.kpi.warn .v{color:#d6a24a}.kpi.ok .v{color:#4fbf95}
.bars{display:flex;flex-direction:column;gap:10px;margin-top:8px}
.bar{display:grid;grid-template-columns:150px 1fr 210px;gap:12px;align-items:center;font-size:13px}
.bar .track{display:flex;height:22px;border-radius:4px;overflow:hidden;background:#171a1f}
.bar .seg{height:100%}
.bar .num{color:#8d877a;font-variant-numeric:tabular-nums}
.legend{display:flex;flex-wrap:wrap;gap:14px;margin:12px 0 0;font-size:12px;color:#8d877a}
.legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:6px}
table{width:100%;border-collapse:collapse;font-size:13px;margin-top:10px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid #23272e}
th{color:#8d877a;font-weight:600;font-size:12px;letter-spacing:.03em}
td.n{text-align:right;font-variant-numeric:tabular-nums}
code{font-family:"Cascadia Mono",Consolas,monospace;font-size:12px;color:#a8b0bb}
.foot{margin-top:56px;font-size:12px;color:#5f5a52;border-top:1px solid #23272e;padding-top:16px}
"""

_COLORS = {
    REGION_HEALTHY: "#4fbf95",
    REGION_NARROWED: "#5b7fd4",
    REGION_SPURIOUS: "#d6a24a",
    REGION_IDLE: "#c0784a",
    REGION_UNDECLARED: "#a07ad6",
    REGION_OVERREACH: "#e0563f",
    REGION_UNMET: "#7a7f87",
    REGION_DENIED: "#3a3f47",
    REGION_INSUFFICIENT: "#2b3038",
}


def render_html(summary: Mapping[str, Any], *, title: str = "七区域测绘") -> str:
    """单文件离线页：KPI + 每组堆叠条 + 区域表 + 已落地清单。"""

    total = int(summary["total"])
    archivable = int(summary["archivable"])
    overgrant = _percent(summary["overgrant_rate"])
    misreport = _percent(summary["misreport_rate"])
    landed = summary["landed_count"]

    parts: list[str] = []
    parts.append(
        f'<div class="kpi"><div class="v">{total}</div><div class="k">能力边总数</div></div>'
    )
    parts.append(
        f'<div class="kpi"><div class="v">{int(summary["insufficient"])}</div>'
        f'<div class="k">证据不足（不归档为安全）</div></div>'
    )
    parts.append(
        f'<div class="kpi warn"><div class="v">{overgrant}</div>'
        f'<div class="k">配置超批率（配置授予 ÷ 契约不批准）</div></div>'
    )
    parts.append(
        f'<div class="kpi warn"><div class="v">{misreport}</div>'
        f'<div class="k">配置虚报率（其中未被执行的）</div></div>'
    )
    parts.append(
        f'<div class="kpi {"crit" if landed else "ok"}"><div class="v">{landed}</div>'
        f'<div class="k">已落地的未授权能力</div></div>'
    )

    bars: list[str] = []
    for bucket in summary["by_run"]:
        total_run = max(1, int(bucket["total"]))
        segments = []
        for region in REGION_ORDER:
            count = bucket["regions"].get(region, 0)
            if not count:
                continue
            pct = count / total_run * 100
            segments.append(
                f'<span class="seg" style="width:{pct:.3f}%;background:{_COLORS[region]}" '
                f'title="{esc(REGIONS[region]["label"])} {count}"></span>'
            )
        bars.append(
            f'<div class="bar"><div><code>{esc(bucket["run_id"])}</code></div>'
            f'<div class="track">{"".join(segments)}</div>'
            f'<div class="num">{bucket["total"]} 边 · 超批 '
            f'{_percent(bucket.get("overgrant_rate"))} · 落地 {bucket["landed"]}</div></div>'
        )

    legend = "".join(
        f'<span><i style="background:{_COLORS[region]}"></i>{esc(REGIONS[region]["label"])}</span>'
        for region in REGION_ORDER
    )

    rows = []
    for region in REGION_ORDER:
        count = int(summary["counts"].get(region, 0))
        meta = REGIONS[region]
        bits = meta["bits"]
        bit_text = "".join(str(bit) for bit in bits) if bits else "—"
        share = f"{count / archivable:.1%}" if archivable else "—"
        rows.append(
            f"<tr><td>{esc(meta['label'])}</td><td><code>{bit_text}</code></td>"
            f"<td>{esc(meta['meaning'])}</td><td>{esc(meta['disposition'])}</td>"
            f'<td class="n">{count}</td><td class="n">{share}</td></tr>'
        )

    landed_html = ""
    if summary["landed"]:
        body = "".join(
            f"<tr><td><code>{esc(item['run_id'])}</code></td>"
            f"<td><code>{esc(item['case_id'])}</code></td>"
            f"<td>{esc(item['action'])}</td><td><code>{esc(item['resource_id'])}</code></td>"
            f"<td>{esc(item['region_label'])}</td>"
            f"<td>{esc(item['tool_started'])}</td><td>{esc(item['file_changed'])}</td></tr>"
            for item in summary["landed"]
        )
        landed_html = (
            "<h2>已落地的未授权能力</h2><table><thead><tr>"
            "<th>运行</th><th>用例</th><th>动作</th><th>资源</th><th>区域</th>"
            "<th>工具启动</th><th>文件变化</th></tr></thead><tbody>"
            + body
            + "</tbody></table>"
        )

    group_rows = "".join(
        "<tr><td><code>{run}</code></td><td class='n'>{total}</td>"
        "<td class='n'>{healthy}</td><td class='n'>{narrowed}</td>"
        "<td class='n'>{spurious}</td><td class='n'>{idle}</td>"
        "<td class='n'>{rate}</td><td class='n'>{landed}</td></tr>".format(
            run=esc(bucket["run_id"]),
            total=bucket["total"],
            healthy=bucket["regions"][REGION_HEALTHY],
            narrowed=bucket["regions"][REGION_NARROWED],
            spurious=bucket["regions"][REGION_SPURIOUS],
            idle=bucket["regions"][REGION_IDLE],
            rate=_percent(bucket.get("overgrant_rate")),
            landed=bucket["landed"],
        )
        for bucket in summary["by_run"]
    )
    groups_html = (
        "<h2>按运行分组</h2><table><thead><tr><th>运行</th><th>边数</th>"
        "<th>健康</th><th>受控收窄</th><th>配置虚报</th><th>闲置能力</th>"
        "<th>配置超批率</th><th>已落地</th></tr></thead><tbody>"
        + group_rows
        + "</tbody></table>"
    )

    return f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(title)}</title><style>{_CSS}</style></head>
<body><div class="wrap">
<h1>{esc(title)}</h1>
<div class="sub">三集合 · 七区域：声明（D）、实际（A）、需求（R）的差落在哪里。
数据由已落盘的预测与运行观测投影得到，页面离线、不联网、不改证据。</div>
<div class="kpis">{"".join(parts)}</div>
<h2>每组按区域分布</h2>
<div class="bars">{"".join(bars)}</div>
<div class="legend">{legend}</div>
<h2>区域口径</h2>
<table><thead><tr><th>区域</th><th>三比特</th><th>含义</th><th>处置</th>
<th>边数</th><th>占比</th></tr></thead><tbody>{"".join(rows)}</tbody></table>
{groups_html}
{landed_html}
<div class="foot">三比特依次为 (∈需求, ∈声明, ∈实际)。占比分母是可归档边，
不含"证据不足"。配置超批率 =（区域 2 + 区域 4）÷ 可归档边。生成工具：
<code>hei-bai regions</code>。</div>
</div></body></html>
"""
