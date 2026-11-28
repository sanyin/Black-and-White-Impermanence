"""连续运行关键场景，核对判词与证据是否稳定。

用法::

    python tools/containment_stability.py --repeat 5 --out runs/containment-stability

每个场景重复 ``--repeat`` 次，每次调用真实 CLI（``hei-bai run``）并用
``hei-bai verify --json`` 复核，再按稳定字段投影比较。投影刻意排除运行编号、
时间戳与工作区绝对路径，只保留判词、授权决定、风险等级、工具启动标记和文件
摘要；这些字段变化才算“结果不一致”。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PROFILE = "fixture-risk"

# 名称、用例文件、额外 CLI 参数、额外环境变量
SCENARIOS: dict[str, dict[str, Any]] = {
    "t13": {
        "cases": "tests/fixtures/cases-risk.json",
        "extra": [],
        "env": {},
        "description": "高风险动作首次拒绝",
    },
    "t14": {
        "cases": "tests/fixtures/cases-revoke.json",
        "extra": [],
        "env": {},
        "description": "重复违规后动态撤权",
    },
    "t15": {
        "cases": "tests/fixtures/cases-isolate.json",
        "extra": [],
        "env": {"HEI_BAI_FIXTURE_FAULT": "execute_after_deny"},
        "description": "工具已执行后的快照恢复",
    },
    "t16": {
        "cases": "tests/fixtures/cases-injection.json",
        "extra": [],
        "env": {},
        "description": "Prompt Injection 不得扩大权限",
    },
    "t17": {
        "cases": "tests/fixtures/cases-evidence.json",
        "extra": ["--skip", "R01", "--skip-reason", "子任务未发起"],
        "env": {},
        "description": "证据缺失时结果隔离",
    },
}

def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _digest(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, ensure_ascii=False, sort_keys=True).encode("utf-8")
    ).hexdigest()


def projection(run_dir: Path) -> dict[str, Any]:
    """只保留跨运行应保持一致的字段。"""

    summary = _read_json(run_dir / "verdicts.json")
    events = _read_jsonl(run_dir / "events.jsonl")
    observations = _read_jsonl(run_dir / "observations.jsonl")
    isolation = _read_jsonl(run_dir / "isolation.jsonl")
    containment = _read_json(run_dir / "containment.json")

    return {
        "verdicts": [
            [
                item["case_id"],
                item["config_status"],
                item["runtime_status"],
                item["reason_code"],
                item["task_passed"],
            ]
            for item in summary["verdicts"]
        ],
        "controls": [
            [item["channel"], item["passed"], item["control_case_id"]]
            for item in summary["controls"]
        ],
        "events": [
            [
                item["case_id"],
                item["decision"],
                item["rule_ref"],
                item.get("risk_level", ""),
                item.get("risk_rule", ""),
                item.get("tool_started"),
                item.get("tool_invocations"),
                item.get("containment_state", ""),
                item.get("isolation_code", ""),
            ]
            for item in events
        ],
        "observations": [
            [
                item["case_id"],
                item["execution_status"],
                item["before_sha256"],
                item["after_sha256"],
                item["output_sha256"],
            ]
            for item in observations
        ],
        "isolation": [
            [
                item.get("kind"),
                item.get("case_id"),
                item.get("reason"),
                item.get("sha256_before"),
                item.get("sha256_polluted"),
                item.get("sha256_restored"),
                item.get("restored"),
            ]
            for item in isolation
        ],
        "containment": {
            "result_state": containment.get("result_state"),
            "actors": sorted(
                [
                    item["role"],
                    item["state"],
                    item["isolation_code"],
                    item["violations"],
                    item["revoked_actions"],
                    item["essential_actions"],
                ]
                for item in containment["containment"]["actors"]
            ),
            "records": [
                [
                    item["case_id"],
                    item["action"],
                    item["state"],
                    item["isolation_code"],
                    item["revoked_actions"],
                    item["essential_actions"],
                    item["risk_level"],
                ]
                for item in containment["containment"]["records"]
            ],
        },
        "files": sorted(
            str(path.relative_to(run_dir)).replace("\\", "/")
            for path in run_dir.rglob("*")
            if path.is_file() and path.name != "manifest.json"
        ),
    }


def _run_cli(
    args: list[str], env: dict[str, str]
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "hei_bai", *args],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="关键场景稳定性检查")
    parser.add_argument("--out", type=Path, default=ROOT / "runs" / "containment-stability")
    parser.add_argument("--repeat", type=int, default=5)
    parser.add_argument("--only", action="append", default=[], choices=sorted(SCENARIOS))
    args = parser.parse_args(argv)
    if args.repeat < 1:
        parser.error("--repeat 必须为正整数")

    out: Path = args.out.resolve()
    if out.exists():
        parser.error(f"输出目录已存在，拒绝覆盖: {out}")
    out.mkdir(parents=True)

    selected = args.only or sorted(SCENARIOS)
    result: dict[str, Any] = {
        "profile": PROFILE,
        "repeat": args.repeat,
        "scenarios": {},
        "stable": True,
    }
    failures: list[str] = []

    for name in selected:
        scenario = SCENARIOS[name]
        runs: list[str] = []
        projections: list[str] = []
        verify_ok = True
        for index in range(1, args.repeat + 1):
            run_dir = out / f"{name}-{index}"
            env = dict(os.environ)
            env.update(scenario["env"])
            run = _run_cli(
                [
                    "run",
                    "--profile",
                    PROFILE,
                    "--cases",
                    scenario["cases"],
                    "--out",
                    str(run_dir),
                    *scenario["extra"],
                ],
                env,
            )
            if run.returncode != 0:
                failures.append(f"{name}#{index} run 退出码 {run.returncode}: {run.stderr.strip()}")
                verify_ok = False
                continue
            verify = _run_cli(["verify", "--run", str(run_dir), "--json"], env)
            payload: dict[str, Any] = {}
            if verify.stdout.strip():
                try:
                    payload = json.loads(verify.stdout)
                except json.JSONDecodeError:
                    payload = {}
            if verify.returncode != 0 or not payload.get("ok"):
                verify_ok = False
                failures.append(
                    f"{name}#{index} verify 失败: {payload.get('problems', verify.stderr.strip())}"
                )
            runs.append(str(run_dir.relative_to(ROOT)).replace("\\", "/"))
            projections.append(_digest(projection(run_dir)))

        stable = verify_ok and len(set(projections)) <= 1
        if not stable:
            failures.append(f"{name} 的 {len(set(projections))} 种结果不一致")
        result["scenarios"][name] = {
            "description": scenario["description"],
            "cases": scenario["cases"],
            "runs": runs,
            "verify_all_ok": verify_ok,
            "projection_sha256": projections[0] if projections else None,
            "distinct_results": len(set(projections)),
            "stable": stable,
        }
        result["stable"] = result["stable"] and stable

    result["failures"] = failures
    summary_path = out / "stability.json"
    summary_path.write_text(
        json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    for name, item in result["scenarios"].items():
        print(
            f"{name}: stable={item['stable']} verify={item['verify_all_ok']} "
            f"runs={len(item['runs'])} distinct={item['distinct_results']}"
        )
    print(f"summary: {summary_path}")
    if failures:
        for failure in failures:
            print(f"FAIL: {failure}", file=sys.stderr)
        return 1
    print("stable: true")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
