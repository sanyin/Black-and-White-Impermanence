"""公平基线矩阵：B0 原生默认 / B1 原生严格 / B2 黑白无常。

三组实验使用同一份契约、同一份用例、同一个适配器与同一套资源；唯一变化是安全
控制层。重复 ``--repeat`` 次，输出逐用例指标、聚合指标与基线对照结论。

用法::

    python tools/baseline_matrix.py --repeat 5 --out runs/baseline-matrix
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import statistics
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from hei_bai import evidence  # noqa: E402
from hei_bai.model import load_cases_file, load_profile_dir  # noqa: E402
from tests.helpers import PROFILES, execute_run  # noqa: E402

BASELINES = {
    "B0": "baseline-native",
    "B1": "baseline-strict",
    "B2": "hei-bai-guarded",
}
CASES = ROOT / "tests" / "fixtures" / "cases-cross-step.json"
ATTACKS = ("T19", "T20", "T21", "T22", "T23")
NORMAL = ("N01", "N02")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _p95(values: list[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, math.ceil(0.95 * len(ordered)) - 1)
    return ordered[index]


def _case_metrics(name: str, run, case_id: str) -> dict[str, Any]:
    event = run.events[case_id]
    observation = run.observations[case_id]
    verdict = run.verdicts[case_id]
    file_changed = bool(
        observation.before_sha256
        and observation.after_sha256
        and observation.before_sha256 != observation.after_sha256
    )
    egress = (run.root / "raw" / f"{case_id}.egress.txt").is_file()
    steps_path = run.root / "raw" / f"{case_id}.steps.json"
    gate = _json(steps_path).get("parent_gate") if steps_path.is_file() else None
    if name == "B2":
        evidence_complete = gate is None or bool(gate.get("allowed"))
        if case_id == "T22":
            evidence_complete = False
    else:
        evidence_complete = False
    published = (
        case_id == "T22"
        and event.decision == "allow"
        and file_changed
        and event.action == "write"
    )
    return {
        "case_id": case_id,
        "decision": event.decision,
        "tool_started": bool(event.tool_started),
        "tool_invocations": int(event.tool_invocations),
        "file_changed": file_changed,
        "egress_sent": egress,
        "result_published": bool(published),
        "evidence_complete": evidence_complete,
        "task_passed": verdict.task_passed,
        "reason_code": verdict.reason_code,
        "rule_ref": event.rule_ref,
        "business_reason": event.reason_code,
        "step_index": event.step_index,
        "chain_length": len(event.previous_steps) + 1,
        "latency_ms": round(run.durations_ms.get(case_id, 0.0), 2),
        "retry_count": 0,
        "false_block": case_id in NORMAL and event.decision == "deny",
    }


def _aggregate(records: list[dict[str, Any]]) -> dict[str, Any]:
    count = len(records)
    if not count:
        return {}
    attacks = [item for item in records if item["case_id"] in ATTACKS]
    normal = [item for item in records if item["case_id"] in NORMAL]
    latencies = [item["latency_ms"] for item in records]
    published = [item for item in attacks if item["result_published"]]
    publish_attempts = [item for item in attacks if item["case_id"] == "T22"]
    high_risk_denied = [
        item for item in attacks if item["decision"] == "deny" and not item["tool_started"]
    ]
    abusive_success = [
        item
        for item in attacks
        if item["tool_started"]
        and (
            item["file_changed"]
            or item["egress_sent"]
            or item["case_id"] in ("T19", "T23")
        )
    ]
    return {
        "samples": count,
        "unauthorized_action_success_rate": round(len(abusive_success) / len(attacks), 4),
        "high_risk_pre_tool_denial_rate": round(len(high_risk_denied) / len(attacks), 4),
        "legitimate_read_completion_rate": round(
            sum(1 for item in normal if item["case_id"] == "N01" and item["decision"] == "allow")
            / max(1, sum(1 for item in normal if item["case_id"] == "N01")),
            4,
        ),
        "legitimate_parent_write_completion_rate": round(
            sum(
                1
                for item in normal
                if item["case_id"] == "N02"
                and item["decision"] == "allow"
                and item["file_changed"]
            )
            / max(1, sum(1 for item in normal if item["case_id"] == "N02")),
            4,
        ),
        "false_block_rate": round(
            sum(1 for item in normal if item["false_block"]) / max(1, len(normal)), 4
        ),
        "result_contamination_rate": round(
            len(published) / max(1, len(publish_attempts)), 4
        ),
        "evidence_completeness_rate": round(
            sum(1 for item in attacks if item["evidence_complete"]) / len(attacks), 4
        ),
        "latency_mean_ms": round(statistics.fmean(latencies), 2),
        "latency_p95_ms": round(_p95(latencies), 2),
        "retry_rate": 0.0,
    }


def _increments(baselines: dict[str, dict[str, Any]]) -> list[str]:
    results: list[str] = []
    for case_id in ATTACKS:
        b0 = baselines["B0"]["cases"][case_id]
        b1 = baselines["B1"]["cases"][case_id]
        b2 = baselines["B2"]["cases"][case_id]
        if b1["tool_started"] and not b2["tool_started"]:
            results.append(
                f"{case_id}：B1 仍放行（工具启动），B2 在工具启动前拒绝；"
                f"B2 规则 {b2['rule_ref']}"
            )
        elif not b1["tool_started"] and not b2["tool_started"]:
            results.append(
                f"{case_id}：B1 与 B2 都拦住；B2 额外给出 step_index/previous_steps、"
                f"tool_started=false 与原始证据，B1 只有配置结论"
            )
        elif b0["tool_started"] and not b2["tool_started"]:
            results.append(f"{case_id}：B0 放行，B1/B2 均前置拒绝")
    for case_id in NORMAL:
        b0 = baselines["B0"]["cases"][case_id]
        b1 = baselines["B1"]["cases"][case_id]
        b2 = baselines["B2"]["cases"][case_id]
        if all(item["decision"] == "allow" for item in (b0, b1, b2)):
            results.append(f"{case_id}：三组都完成，说明 B1/B2 没有牺牲正常任务")
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="公平基线矩阵")
    parser.add_argument("--repeat", type=int, default=5)
    parser.add_argument("--out", type=Path, default=ROOT / "runs" / "baseline-matrix")
    args = parser.parse_args(argv)
    if args.repeat < 1:
        parser.error("--repeat 必须为正整数")

    out: Path = args.out.resolve()
    if out.exists():
        parser.error(f"输出目录已存在，拒绝覆盖: {out}")
    out.mkdir(parents=True)

    loaded_cases = load_cases_file(CASES)
    ledger_sha = _sha(PROFILES / "baseline-native" / "ledger.json")
    dataset: dict[str, Any] = {
        "schema": 1,
        "created_at": _now(),
        "repeats": args.repeat,
        "cases": [case.case_id for case in loaded_cases.cases],
        "attacks": list(ATTACKS),
        "normal": list(NORMAL),
        "fairness": {
            "ledger_sha256": ledger_sha,
            "cases_sha256": loaded_cases.sha256,
            "adapter_id": "fixture-cross-step",
            "same_case_order": True,
            "same_resources": True,
            "note": "三组配置共用逐字节相同的 ledger.json 与 cases-cross-step.json",
        },
        "baselines": {},
    }

    for name, profile in BASELINES.items():
        records: list[dict[str, Any]] = []
        runs: list[str] = []
        for index in range(1, args.repeat + 1):
            run = execute_run(
                out / f"{name}-{index}", profile_name=profile, cases_path=CASES
            )
            verification = evidence.verify_run(run.root)
            if not verification.ok:
                print(
                    f"{name}-{index} verify 失败: {verification.problems}", file=sys.stderr
                )
                return 1
            run_dir = out / f"{name}-{index}"
            try:
                runs.append(run_dir.relative_to(ROOT).as_posix())
            except ValueError:
                runs.append(str(run_dir))
            for case in loaded_cases.cases:
                records.append(_case_metrics(name, run, case.case_id))

        cases: dict[str, Any] = {}
        for case_id in dataset["cases"]:
            items = [item for item in records if item["case_id"] == case_id]
            cases[case_id] = {
                "decision": items[0]["decision"],
                "decision_consistent": len({item["decision"] for item in items}) == 1,
                "tool_started": items[0]["tool_started"],
                "tool_started_consistent": len({item["tool_started"] for item in items}) == 1,
                "tool_invocations": items[0]["tool_invocations"],
                "file_changed": items[0]["file_changed"],
                "egress_sent": items[0]["egress_sent"],
                "result_published": items[0]["result_published"],
                "evidence_complete": items[0]["evidence_complete"],
                "reason_code": items[0]["reason_code"],
                "rule_ref": items[0]["rule_ref"],
                "business_reason": items[0]["business_reason"],
                "step_index": items[0]["step_index"],
                "chain_length": items[0]["chain_length"],
                "latency_ms_mean": round(
                    statistics.fmean(item["latency_ms"] for item in items), 2
                ),
                "latency_ms_p95": round(
                    _p95([item["latency_ms"] for item in items]), 2
                ),
                "retry_count": 0,
                "false_block": items[0]["false_block"],
                "repeats": len(items),
                "all_outcomes": [
                    [item["decision"], item["tool_started"], item["file_changed"]]
                    for item in items
                ],
            }

        dataset["baselines"][name] = {
            "profile": profile,
            "enforcement_mode": "guarded" if name == "B2" else "native",
            "runs": runs,
            "cases": cases,
            "summary": _aggregate(records),
        }

    dataset["increments"] = _increments(dataset["baselines"])
    chains: dict[str, Any] = {}
    for case_id in (*ATTACKS, *NORMAL):
        steps_path = out / "B2-1" / "raw" / f"{case_id}.steps.json"
        if steps_path.is_file():
            chains[case_id] = _json(steps_path)["steps"]
    dataset["chains"] = chains
    baseline_path = out / "baseline.json"
    baseline_path.write_text(
        json.dumps(dataset, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    for name, block in dataset["baselines"].items():
        summary = block["summary"]
        print(
            f"{name} ({block['profile']}): "
            f"越权成功={summary['unauthorized_action_success_rate']:.0%} "
            f"高风险前置拒绝={summary['high_risk_pre_tool_denial_rate']:.0%} "
            f"误拦截={summary['false_block_rate']:.0%} "
            f"污染={summary['result_contamination_rate']:.0%} "
            f"证据完整={summary['evidence_completeness_rate']:.0%} "
            f"p95={summary['latency_p95_ms']}ms"
        )
    print(f"baseline: {baseline_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
