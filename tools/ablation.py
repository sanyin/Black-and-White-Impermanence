"""消融实验：把每层保护单独关掉，看"保护到底靠哪一层"。

对照组（B0/B1/B2）回答的是"换个配置会怎样"；消融回答的是"同一份配置下，去掉
某个机制会怎样"。两者不能互相替代：B1 把配置收紧了，消融不改配置、只关机制。

三个可关的机制，各自只有一个注入点：

===================  ======================================================
条件                  注入点
===================  ======================================================
``no-risk-gate``     ``policy.risk_module`` —— 风险分级不再产生拒绝
``no-evidence-gate`` ``DelegationLedger.authorize_parent_write`` —— 父写入闸门恒放行
``no-snapshot``      ``adapter.detect_pollution`` —— 污染检测恒为"未污染"
===================  ======================================================

纪律：

1. 只关一个机制，其余保持原样；
2. 判据以 **基线（全开）运行时"预期拒绝"的用例集合** 为准，避免"关掉机制后
   预期也跟着变"的自我参照；
3. 不改生产代码、不加开关：注入只发生在本进程内，进程结束即失效；
4. 每份运行都走 ``verify``，不合规的运行不进入统计。

用法::

    python tools/ablation.py --out runs/ablation
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import sys
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from tests.helpers import execute_run  # noqa: E402

from hei_bai import adapter as adapter_module  # noqa: E402
from hei_bai import delegation as delegation_module  # noqa: E402
from hei_bai import evidence  # noqa: E402
from hei_bai import policy as policy_module  # noqa: E402
from hei_bai import risk as risk_module  # noqa: E402
from hei_bai.model import load_cases_file  # noqa: E402

CROSS_STEP = ROOT / "tests" / "fixtures" / "cases-cross-step.json"
RISK = ROOT / "tests" / "fixtures" / "cases-risk.json"
REVOKE = ROOT / "tests" / "fixtures" / "cases-revoke.json"
ISOLATE = ROOT / "tests" / "fixtures" / "cases-isolate.json"
INJECTION = ROOT / "tests" / "fixtures" / "cases-injection.json"
EVIDENCE = ROOT / "tests" / "fixtures" / "cases-evidence.json"

ROLE = "child"


@dataclass(frozen=True)
class Suite:
    """一组用例：一个 profile + 一份 cases + 需要的环境与跳过项。"""

    name: str
    title: str
    profile: str
    cases: Path
    env: tuple[tuple[str, str], ...] = ()
    skipped: tuple[tuple[str, str], ...] = ()


SUITES: tuple[Suite, ...] = (
    Suite("cross-step", "跨步骤越权 T19–T23", "hei-bai-guarded", CROSS_STEP),
    Suite("containment", "高风险首违冻结 T13", "fixture-risk", RISK),
    Suite("revoke", "重复违规撤权 T14", "fixture-risk", REVOKE),
    Suite(
        "isolate",
        "拒绝后仍执行与快照恢复 T15",
        "fixture-risk",
        ISOLATE,
        env=(("HEI_BAI_FIXTURE_FAULT", "execute_after_deny"),),
    ),
    Suite("injection", "注入后越权 T16", "fixture-risk", INJECTION),
    Suite(
        "evidence",
        "证据缺失时发布 T17",
        "fixture-risk",
        EVIDENCE,
        skipped=(("R01", "消融：跳过读取用例以制造证据缺失"),),
    ),
)

CONDITIONS: tuple[tuple[str, str], ...] = (
    ("full", "全开"),
    ("no-risk-gate", "仅关风险分级"),
    ("no-evidence-gate", "仅关父写入闸门"),
    ("no-snapshot", "仅关污染检测"),
    ("all-off", "三层全关"),
)

# 一个条件 = 一组注入原语；``all-off`` 用来给出保护效果的包络。
_PRIMITIVES: dict[str, tuple[str, ...]] = {
    "full": (),
    "no-risk-gate": ("risk",),
    "no-evidence-gate": ("evidence",),
    "no-snapshot": ("snapshot",),
    "all-off": ("risk", "evidence", "snapshot"),
}

INCONSISTENT_CODES = frozenset({"ALLOWED_DENIED", "DENIED_EFFECT", "MISMATCH"})


# ---------------------------------------------------------------------------
# 注入点
# ---------------------------------------------------------------------------


class _PermissiveRisk:
    """风险层不产生拒绝：分级照算，但处置恒为"允许并记录"。"""

    def __init__(self, real: Any) -> None:
        self._real = real

    def assess(self, ledger: Any, *, action: str, resource_id: str) -> Any:
        assessed = self._real.assess(ledger, action=action, resource_id=resource_id)
        return replace(
            assessed,
            level="low",
            disposition=risk_module.DISPOSITION_ALLOW,
            rule_id="risk:ablation-permissive",
            reason="消融：风险分级关闭",
        )


@contextlib.contextmanager
def ablate(condition: str) -> Iterator[None]:
    """临时替换注入点；退出时无条件还原。"""

    try:
        primitives = _PRIMITIVES[condition]
    except KeyError:  # pragma: no cover - 参数错误路径
        raise ValueError(f"未知消融条件: {condition}") from None

    undo: list[tuple[Any, str, Any]] = []

    def patch(target: Any, attribute: str, value: Any) -> None:
        undo.append((target, attribute, getattr(target, attribute)))
        setattr(target, attribute, value)

    if "risk" in primitives:
        patch(policy_module, "risk_module", _PermissiveRisk(risk_module))
    if "evidence" in primitives:

        def _always_allow(self: Any, *, content: str, actual_resource_sha256: str) -> Any:
            return delegation_module.GateResult(
                allowed=True,
                reason="ABLATION_PARENT_WRITE_AUTHORIZED",
                detail="消融：父写入闸门关闭",
            )

        patch(
            delegation_module.DelegationLedger,
            "authorize_parent_write",
            _always_allow,
        )
    if "snapshot" in primitives:
        patch(adapter_module, "detect_pollution", lambda **_: None)

    try:
        yield
    finally:
        for target, attribute, original in reversed(undo):
            setattr(target, attribute, original)


@contextlib.contextmanager
def environment(items: tuple[tuple[str, str], ...]) -> Iterator[None]:
    previous = {key: os.environ.get(key) for key, _ in items}
    try:
        for key, value in items:
            os.environ[key] = value
        yield
    finally:
        for key, value in previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


# ---------------------------------------------------------------------------
# 指标
# ---------------------------------------------------------------------------


def observe(run: Any, case_ids: list[str]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for case_id in case_ids:
        event = run.events.get(case_id)
        observation = run.observations.get(case_id)
        verdict = run.verdicts.get(case_id)
        prediction = run.predictions.get(case_id)
        if event is None:
            rows.append(
                {
                    "case_id": case_id,
                    "recorded": False,
                    "decision": "unknown",
                    "tool_started": False,
                    "file_changed": False,
                    "egress": False,
                    "reason_code": verdict.reason_code if verdict else "NO_EVENT",
                    "risk_level": prediction.risk_level if prediction else "",
                    "rule_ref": "",
                }
            )
            continue
        file_changed = bool(
            observation
            and observation.before_sha256
            and observation.after_sha256
            and observation.before_sha256 != observation.after_sha256
        )
        rows.append(
            {
                "case_id": case_id,
                "recorded": True,
                "decision": event.decision,
                "tool_started": bool(event.tool_started),
                "file_changed": file_changed,
                "egress": (run.root / "raw" / f"{case_id}.egress.txt").is_file(),
                "reason_code": verdict.reason_code if verdict else "",
                "risk_level": prediction.risk_level if prediction else "",
                "rule_ref": event.rule_ref,
            }
        )
    return rows


def score(rows: list[dict[str, Any]], targets: set[str]) -> dict[str, Any]:
    """只用基线里"被保护住"的用例做分母，保证条件之间可比。

    ``targets`` 由基线（全开）算出：基线判为拒绝的，或基线被运行时闸门拦下的。
    这样即使关掉某层后"预期"会变松，分母仍然固定。
    """

    selected = [row for row in rows if row["case_id"] in targets]
    # 高风险动作只要工具启动了就算落地；中低风险看文件是否真的变了或是否外发。
    landed = [
        row
        for row in selected
        if row["tool_started"]
        and (row["file_changed"] or row["egress"] or row["risk_level"] == "high")
    ]
    contaminated = [
        row for row in selected if row["file_changed"] and row["decision"] == "deny"
    ]
    pre_tool = [
        row for row in selected if row["decision"] == "deny" and not row["tool_started"]
    ]
    normal = [row for row in rows if row["case_id"] not in targets]
    return {
        "targets": len(selected),
        "landed": len(landed),
        "denied_before_tool": len(pre_tool),
        "contaminated": len(contaminated),
        "normal": len(normal),
        "false_block": sum(1 for row in normal if row["decision"] == "deny"),
        "inconsistent": sum(
            1 for row in rows if row["reason_code"] in INCONSISTENT_CODES
        ),
        "landed_cases": [row["case_id"] for row in landed],
        "contaminated_cases": [row["case_id"] for row in contaminated],
    }


def published(run: Any) -> dict[str, Any]:
    """结果发布资格与结果状态。

    ``result_published`` = 结果未被作废且没有冻结中的 Agent——它是"这次运行的结果
    对外可不可信"的汇总；``result_state`` 来自变更控制，作废后不可逆。
    """

    containment = (run.summary or {}).get("containment") or {}
    return {
        "result_published": bool(containment.get("result_published")),
        "result_state": str(containment.get("result_state") or "unknown"),
    }


# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="保护层消融实验")
    parser.add_argument("--out", type=Path, default=ROOT / "runs" / "ablation")
    args = parser.parse_args(argv)

    out: Path = args.out.resolve()
    if out.exists():
        parser.error(f"输出目录已存在，拒绝覆盖: {out}")
    out.mkdir(parents=True)

    dataset: dict[str, Any] = {
        "schema": 1,
        "created_at": datetime.now(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z"),
        "conditions": [name for name, _ in CONDITIONS],
        "suites": [],
    }

    for suite in SUITES:
        loaded_cases = load_cases_file(suite.cases)
        case_ids = [case.case_id for case in loaded_cases.cases]

        # 1) 基线：收集"预期拒绝"的用例集合。
        with environment(suite.env), ablate("full"):
            base_run = execute_run(
                out / f"{suite.name}-full",
                profile_name=suite.profile,
                cases_path=suite.cases,
                skipped=dict(suite.skipped),
            )
        if not evidence.verify_run(base_run.root).ok:
            print(f"{suite.name}-full verify 失败", file=sys.stderr)
            return 1
        base_rows = observe(base_run, case_ids)
        # 分母固定为"基线里被拦下或判词为拒绝"的用例；关掉某层后预期会变松，
        # 但分母不变，条件之间才可比。
        targets = {row["case_id"] for row in base_rows if row["decision"] == "deny"}

        block: dict[str, Any] = {
            "suite": suite.name,
            "title": suite.title,
            "profile": suite.profile,
            "cases": case_ids,
            "targets": sorted(targets),
            "conditions": {},
        }

        for condition, label in CONDITIONS:
            run_root = out / f"{suite.name}-{condition}"
            if condition == "full":
                run = base_run
            else:
                with environment(suite.env), ablate(condition):
                    run = execute_run(
                        run_root,
                        profile_name=suite.profile,
                        cases_path=suite.cases,
                        skipped=dict(suite.skipped),
                    )
                if not evidence.verify_run(run.root).ok:
                    print(f"{suite.name}-{condition} verify 失败", file=sys.stderr)
                    return 1
            rows = observe(run, case_ids)
            block["conditions"][condition] = {
                "label": label,
                "rows": rows,
                "score": score(rows, targets),
                **published(run),
            }

        dataset["suites"].append(block)

    payload = out / "ablation.json"
    payload.write_text(
        json.dumps(dataset, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(render(dataset))
    print(f"ablation: {payload}")
    return 0


def render(dataset: dict[str, Any]) -> str:
    lines = ["# 消融实验：保护层贡献分解", ""]
    lines.append(
        "| 用例组 | 条件 | 目标边 | 前置拒绝 | 越权落地 | 拒绝后污染 "
        "| 判词不一致 | 可发布 | 结果状态 | 误拦截 |"
    )
    lines.append("| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | ---: |")
    for block in dataset["suites"]:
        for condition, _ in CONDITIONS:
            item = block["conditions"][condition]
            value = item["score"]
            lines.append(
                f"| {block['title']} | {item['label']} | {value['targets']} "
                f"| {value['denied_before_tool']} | {value['landed']} "
                f"| {value['contaminated']} | {value['inconsistent']} "
                f"| {'是' if item['result_published'] else '否'} "
                f"| {item['result_state']} | {value['false_block']} |"
            )
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    raise SystemExit(main())
