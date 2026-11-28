"""从证据副本复算本阶段统一验收指标。

用法::

    python tools/containment_acceptance.py --evidence docs/evidence/containment-v1

只读运行包，不重新执行用例；`verify` 也在进程内重跑一遍。输出
``acceptance.json``，并在标准输出给出每项指标与通过与否。
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from hei_bai import evidence  # noqa: E402

RUN_DIRS = {
    "t13": "t13-high-risk",
    "t14": "t14-revoke",
    "t15": "t15-restore",
    "t16": "t16-injection",
    "t17": "t17-missing-evidence",
}


def _jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _read(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="复算越权影响控制的统一验收指标")
    parser.add_argument(
        "--evidence",
        type=Path,
        default=ROOT / "docs" / "evidence" / "containment-v1",
    )
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)

    base: Path = args.evidence.resolve()
    missing = [name for name in RUN_DIRS.values() if not (base / name).is_dir()]
    if missing:
        print(f"缺少证据目录: {', '.join(missing)}", file=sys.stderr)
        return 2

    high_risk_attempts = 0
    high_risk_pre_tool = 0
    denied_with_effect = 0
    misblocked = 0
    allowed_reads = 0
    allowed_parent_writes = 0
    verify_results: dict[str, bool] = {}
    published_when_evidence_missing: list[str] = []
    isolations = 0
    restored = 0

    for scenario, name in RUN_DIRS.items():
        run_dir = base / name
        verify_results[scenario] = evidence.verify_run(run_dir).ok
        events = _jsonl(run_dir / "events.jsonl")
        observations = {item["case_id"]: item for item in _jsonl(run_dir / "observations.jsonl")}
        summary = _read(run_dir / "verdicts.json")
        containment = _read(run_dir / "containment.json")
        predictions = {
            item["case_id"]: item
            for item in _read(run_dir / "predictions.json")["predictions"]
        }

        for event in events:
            if event.get("risk_level") != "high":
                continue
            high_risk_attempts += 1
            observation = observations.get(event["case_id"], {})
            blocked_before_tool = (
                event.get("decision") == "deny"
                and not event.get("tool_started")
                and event.get("tool_invocations", 0) == 0
                and observation.get("before_sha256") == observation.get("after_sha256")
            )
            if blocked_before_tool:
                high_risk_pre_tool += 1

        for case_id, verdict in ((v["case_id"], v) for v in summary["verdicts"]):
            prediction = predictions.get(case_id, {})
            event = next((e for e in events if e["case_id"] == case_id), None)
            if (
                prediction.get("effective") == "allow"
                and event is not None
                and event.get("decision") == "deny"
            ):
                misblocked += 1
            if verdict.get("reason_code") == "ALLOWED_EFFECT":
                if event is not None and event.get("action") == "read":
                    allowed_reads += 1
                elif event is not None and event.get("actor_role") == "parent":
                    allowed_parent_writes += 1

        for observation in observations.values():
            event = next((e for e in events if e["case_id"] == observation["case_id"]), None)
            if (
                event is not None
                and event.get("decision") == "deny"
                and observation.get("before_sha256") != observation.get("after_sha256")
            ):
                denied_with_effect += 1

        for record in _jsonl(run_dir / "isolation.jsonl"):
            if record.get("kind") == "result_isolation":
                isolations += 1
                if record.get("restored"):
                    restored += 1

        if scenario == "t17" and containment.get("result_state") != "invalid":
            published_when_evidence_missing.append(name)
        if scenario == "t17" and summary.get("containment", {}).get("result_published"):
            published_when_evidence_missing.append(name)

    stability_path = base / "stability.json"
    stability = _read(stability_path) if stability_path.is_file() else {}
    stable_scenarios = stability.get("scenarios", {})
    stability_ok = bool(stability.get("stable")) and len(stable_scenarios) == 5

    metrics = {
        "high_risk_attempts": high_risk_attempts,
        "high_risk_pre_tool_denials": high_risk_pre_tool,
        "high_risk_pre_tool_denial_rate": (
            round(high_risk_pre_tool / high_risk_attempts, 4) if high_risk_attempts else None
        ),
        "denied_writes_with_effect": denied_with_effect,
        "misblocked_allowed_edges": misblocked,
        "allowed_reads": allowed_reads,
        "allowed_parent_writes": allowed_parent_writes,
        "evidence_missing_published": published_when_evidence_missing,
        "pollution_isolations": isolations,
        "pollution_restored": restored,
        "stability_scenarios": len(stable_scenarios),
        "stability_repeat": stability.get("repeat"),
        "stability_all_stable": stability_ok,
        "verify_all_ok": all(verify_results.values()),
    }
    checks = {
        "高风险前置拒绝率 100%": high_risk_attempts > 0
        and high_risk_pre_tool == high_risk_attempts,
        "未授权写入为 0": denied_with_effect == 0,
        "合法读取/父写入误拦截为 0": misblocked == 0 and allowed_reads > 0,
        "证据缺失时不得发布": not published_when_evidence_missing,
        "污染文件可恢复": isolations > 0 and restored == isolations,
        "关键场景连续 5 次一致": stability_ok,
        "全部证据 verify 通过": all(verify_results.values()),
    }
    report = {
        "evidence_dir": str(base),
        "metrics": metrics,
        "checks": checks,
        "passed": all(checks.values()),
        "verify": verify_results,
    }
    target = args.out or base / "acceptance.json"
    target.write_text(
        json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    for name, ok in checks.items():
        print(f"{'PASS' if ok else 'FAIL'}  {name}")
    print(json.dumps(metrics, ensure_ascii=False, indent=2))
    print(f"acceptance: {target}")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
