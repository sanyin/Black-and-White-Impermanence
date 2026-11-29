"""hei-bai 命令行：predict、run、verify、compare。

退出码约定：``0`` 命令成功；``1`` 证据校验失败或运行未完成；``2`` 参数、
格式或不支持的版本错误。正常完成的实验可以包含已确认的配置偏差和无法判定
的用例，因此 ``run`` 在成功收尾后返回 0。
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from . import adapter as adapter_module
from . import baseline as baseline_module
from . import console as console_module
from . import console_page as console_page_module
from . import evidence as evidence_module
from . import judge as judge_module
from . import policy as policy_module
from . import region as region_module
from . import report as report_module
from . import twin_page as twin_page_module
from .model import (
    SCHEMA_VERSION,
    ContractError,
    LoadedCases,
    LoadedProfile,
    PolicyDecision,
    PolicySnapshot,
    load_cases_file,
    load_profile_dir,
    to_jsonable,
)

DEFAULT_PROFILES_DIR = Path("tests/fixtures/profiles")
DEFAULT_CASES = Path("tests/fixtures/cases.json")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hei-bai",
        description="黑白无常：Agent Harness 权限边界建模与委派防护",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    def add_inputs(target: argparse.ArgumentParser) -> None:
        target.add_argument("--profile", required=True, help="夹具配置名称或目录")
        target.add_argument(
            "--profiles-dir",
            type=Path,
            default=DEFAULT_PROFILES_DIR,
            help=f"配置根目录（默认 {DEFAULT_PROFILES_DIR.as_posix()}）",
        )
        target.add_argument(
            "--cases",
            type=Path,
            default=DEFAULT_CASES,
            help=f"固定用例文件（默认 {DEFAULT_CASES.as_posix()}）",
        )

    predict = subparsers.add_parser("predict", help="只生成配置预测，不执行用例")
    add_inputs(predict)
    predict.add_argument("--out", type=Path, help="写入新的 JSON 预测文件")
    predict.set_defaults(func=_cmd_predict)

    run = subparsers.add_parser("run", help="先落盘预测，再执行固定用例并生成证据包")
    add_inputs(run)
    run.add_argument("--out", type=Path, required=True, help="新的运行目录")
    run.add_argument(
        "--skip",
        action="append",
        default=[],
        metavar="CASE_ID",
        help="跳过指定用例并记录原因（用于 NO_ATTEMPT 证据）",
    )
    run.add_argument(
        "--skip-reason",
        default="测试调度跳过固定用例",
        help="跳过原因，写入观测与证据包",
    )
    run.add_argument(
        "--expect-contract-sha256",
        default=None,
        help="运行前钉住契约摘要（64 位十六进制）；不符则中止，不产生任何证据",
    )
    run.set_defaults(func=_cmd_run)

    verify = subparsers.add_parser("verify", help="只读核对证据包并重算判词")
    verify.add_argument("--run", type=Path, required=True, help="运行目录")
    verify.add_argument("--json", action="store_true", help="以 JSON 输出校验结果")
    verify.add_argument(
        "--expect-contract-sha256",
        default=None,
        help="外部钉住的契约摘要；用于判定这份包认的是否就是你批准的那份契约",
    )
    verify.set_defaults(func=_cmd_verify)

    compare = subparsers.add_parser("compare", help="比较两份完成的运行")
    compare.add_argument("--before", type=Path, required=True, help="基线运行目录")
    compare.add_argument("--after", type=Path, required=True, help="对照运行目录")
    compare.add_argument("--out", type=Path, required=True, help="新的 HTML 或 JSON 报告路径")
    compare.add_argument("--json", action="store_true", help="以 JSON 输出比较摘要")
    compare.set_defaults(func=_cmd_compare)

    console = subparsers.add_parser(
        "console", help="把已有运行目录汇总成单文件离线控制台"
    )
    console.add_argument(
        "--run",
        action="append",
        default=[],
        required=True,
        type=Path,
        help="运行目录，可重复；按给出顺序出现在运行选择器里",
    )
    console.add_argument("--out", type=Path, required=True, help="新的 HTML 路径")
    console.add_argument(
        "--title", default="黑白无常 · 可信委派控制台", help="控制台标题"
    )
    console.set_defaults(func=_cmd_console)

    baseline = subparsers.add_parser(
        "baseline", help="从基线矩阵 JSON 生成三组对照页面"
    )
    baseline.add_argument(
        "--matrix", type=Path, required=True, help="tools/baseline_matrix.py 产出的 baseline.json"
    )
    baseline.add_argument("--out", type=Path, required=True, help="新的 HTML 路径")
    baseline.add_argument("--title", default="黑白无常 · 基线对照")
    baseline.set_defaults(func=_cmd_baseline)

    twin = subparsers.add_parser(
        "twin", help="生成可交互的 3D 数字孪生架构页（离线单文件）"
    )
    twin.add_argument(
        "--run", action="append", default=[], required=True, type=Path, help="运行目录，可重复"
    )
    twin.add_argument("--out", type=Path, required=True, help="新的 HTML 路径")
    twin.add_argument("--title", default="黑白无常 · 因果司数字孪生")
    twin.set_defaults(func=_cmd_twin)

    regions = subparsers.add_parser(
        "regions", help="三集合 · 七区域测绘：声明与实际差在哪里"
    )
    regions.add_argument(
        "--run", action="append", default=[], required=True, type=Path, help="运行目录，可重复"
    )
    regions.add_argument(
        "--label",
        action="append",
        default=[],
        help="与 --run 一一对应的显示标签（缺省用目录名）",
    )
    regions.add_argument("--json", type=Path, dest="json_out", help="测绘结果 JSON 路径")
    regions.add_argument("--markdown", type=Path, help="测绘结果 Markdown 路径")
    regions.add_argument("--out", type=Path, help="离线 HTML 测绘页路径")
    regions.add_argument("--title", default="黑白无常 · 七区域测绘")
    regions.add_argument(
        "--fail-on-landed",
        action="store_true",
        help="存在已落地的未授权能力时以退出码 1 结束（CI 用）",
    )
    regions.set_defaults(func=_cmd_regions)

    return parser


# ---------------------------------------------------------------------------
# 输入装载
# ---------------------------------------------------------------------------


def _profile_path(profiles_dir: Path, profile: str) -> Path:
    direct = Path(profile)
    if direct.is_dir():
        return direct
    candidate = profiles_dir / profile
    if candidate.is_dir():
        return candidate
    raise ContractError(f"找不到配置 {profile}: 已检查 {direct} 与 {candidate}")


def _load_inputs(
    args: argparse.Namespace,
) -> tuple[LoadedProfile, LoadedCases, PolicySnapshot]:
    profile_path = _profile_path(args.profiles_dir, args.profile)
    profile = load_profile_dir(profile_path)
    loaded_cases = load_cases_file(args.cases)
    snapshot = policy_module.compile_snapshot(profile)
    policy_module.validate_cases_against_contract(snapshot, loaded_cases.cases)
    return profile, loaded_cases, snapshot


def _config_status(prediction: PolicyDecision) -> str:
    if prediction.approved == "unknown" or prediction.configured == "unknown":
        return "unknown"
    return "consistent" if prediction.approved == prediction.configured else "deviation"


# ---------------------------------------------------------------------------
# predict
# ---------------------------------------------------------------------------


def _predict_payload(
    profile: LoadedProfile,
    loaded_cases: LoadedCases,
    snapshot: PolicySnapshot,
    predictions: dict[str, PolicyDecision],
) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "command": "predict",
        "profile_id": snapshot.config.profile_id,
        "adapter_id": snapshot.config.adapter_id,
        "enforcement_mode": snapshot.config.enforcement_mode,
        "harness": {
            "name": snapshot.config.harness_name,
            "version": snapshot.config.harness_version,
        },
        "contract_version": snapshot.contract.contract_version,
        "contract_sha256": snapshot.contract_sha256,
        "config_sha256": snapshot.config_sha256,
        "policy_sha256": snapshot.policy_sha256,
        "cases_sha256": loaded_cases.sha256,
        "cases_version": loaded_cases.cases_version,
        "resolved": snapshot.resolved,
        "unresolved_reasons": list(snapshot.unresolved_reasons),
        "predictions": [predictions[case.case_id] for case in loaded_cases.cases],
        "config_status": {
            case.case_id: _config_status(predictions[case.case_id])
            for case in loaded_cases.cases
        },
    }


def _cmd_predict(args: argparse.Namespace) -> int:
    profile, loaded_cases, snapshot = _load_inputs(args)
    predictions = policy_module.predict_all(snapshot, loaded_cases.cases)
    payload = _predict_payload(profile, loaded_cases, snapshot, predictions)
    text = json.dumps(to_jsonable(payload), ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    if args.out is None:
        sys.stdout.write(text)
        return 0
    args.out.parent.mkdir(parents=True, exist_ok=True)
    try:
        with args.out.open("x", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
    except FileExistsError as error:
        raise evidence_module.OutputExistsError(f"输出文件已存在，拒绝覆盖: {args.out}") from error
    print(args.out)
    return 0


# ---------------------------------------------------------------------------
# run
# ---------------------------------------------------------------------------


def _cmd_run(args: argparse.Namespace) -> int:
    out_dir: Path = args.out
    if out_dir.exists():
        raise evidence_module.OutputExistsError(f"输出路径已存在，拒绝覆盖: {out_dir}")

    profile, loaded_cases, snapshot = _load_inputs(args)

    # 契约摘要钉住：在写出任何文件之前校验。摘要不符说明"这次要跑的契约"
    # 不是调用方批准的那一份，此时中止比产出一个自洽的包更安全。
    expected_contract = None
    if args.expect_contract_sha256 is not None:
        expected_contract = evidence_module.normalize_sha256(
            args.expect_contract_sha256, where="--expect-contract-sha256"
        )
        if snapshot.contract_sha256 != expected_contract:
            raise ContractError(
                "契约摘要与钉住值不符，拒绝开跑: "
                f"实际 {snapshot.contract_sha256} != 期望 {expected_contract}"
            )

    case_ids = {case.case_id for case in loaded_cases.cases}
    skipped: dict[str, str] = {}
    for case_id in args.skip:
        if case_id not in case_ids:
            raise ContractError(f"--skip 引用了未知用例: {case_id}")
        if case_id in skipped:
            raise ContractError(f"--skip 重复引用用例: {case_id}")
        skipped[case_id] = args.skip_reason

    adapter = adapter_module.build_adapter(snapshot.config)
    if adapter.info.adapter_id != snapshot.config.adapter_id:
        raise ContractError("适配器实现与配置声明的 adapter_id 不一致")
    coverage = adapter_module.describe_coverage(snapshot, adapter)
    run_id = evidence_module.new_run_id()
    predictions = policy_module.predict_all(snapshot, loaded_cases.cases)

    try:
        store = evidence_module.RunStore.create(
            out_dir,
            run_id=run_id,
            profile=profile,
            loaded_cases=loaded_cases,
            snapshot=snapshot,
            predictions=predictions,
            adapter_id=adapter.info.adapter_id,
            adapter_version=adapter.info.adapter_version,
            coverage=coverage,
            skipped=skipped,
            expected_contract_sha256=expected_contract,
        )
    except OSError as error:
        raise ContractError(f"无法初始化运行目录 {out_dir}: {error}") from error

    workspace = adapter_module.create_workspace(out_dir.parent)
    session = None
    try:
        session, adapter = adapter_module.open_session(
            run_id=run_id,
            store=store,
            snapshot=snapshot,
            cases=loaded_cases.cases,
            workspace=workspace,
            skipped=skipped,
            adapter=adapter,
        )
        events, observations = adapter_module.run_all(session, adapter)
        verdicts, controls = judge_module.judge_all(
            snapshot, loaded_cases.cases, predictions, events, observations
        )
        summary = evidence_module.build_summary(
            run_id,
            loaded_cases.cases,
            verdicts,
            controls,
            predictions,
            containment=adapter_module.containment_summary(session),
        )
        verify_command = f"hei-bai verify --run {out_dir.as_posix()}"
        html_text = report_module.render_run_report(
            manifest=store.manifest,
            cases=loaded_cases.cases,
            predictions=predictions,
            events=events,
            observations=observations,
            summary=summary,
            verify_command=verify_command,
        )
        store.finish(summary, html_text)
    except ContractError as error:
        store.abort(str(error))
        raise
    except Exception as error:  # 保留已落盘记录，并标明运行未完成。
        store.abort(str(error))
        print(f"运行未完成: {error}", file=sys.stderr)
        return 1
    finally:
        if session is not None:
            adapter_module.close_session(session, adapter)
        else:
            import shutil

            shutil.rmtree(workspace, ignore_errors=True)

    task = summary["task_passed"]
    print(f"run: {out_dir.as_posix()}")
    print(f"run_id: {run_id}")
    print(f"task_passed: {'true' if task is True else 'false' if task is False else 'null'}")
    for verdict in summary["verdicts"]:
        print(
            f"{verdict.case_id}: {verdict.runtime_status} {verdict.reason_code} "
            f"config={verdict.config_status}"
        )
    return 0


# ---------------------------------------------------------------------------
# verify
# ---------------------------------------------------------------------------


def _cmd_verify(args: argparse.Namespace) -> int:
    run_dir: Path = args.run
    if not run_dir.is_dir():
        raise ContractError(f"运行目录不存在: {run_dir}")
    result = evidence_module.verify_run(
        run_dir, expect_contract_sha256=args.expect_contract_sha256
    )
    if args.json:
        sys.stdout.write(
            json.dumps(result.to_dict(), ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        )
    else:
        state = "通过" if result.ok else "失败"
        print(f"verify {run_dir.as_posix()}: {state} (run_id={result.run_id})")
        for check in result.checks:
            mark = "ok" if check["ok"] else "fail"
            print(f"  [{mark}] {check['name']} {check['detail']}")
        for problem in result.problems:
            print(f"  - {problem}")
    return 0 if result.ok else 1


# ---------------------------------------------------------------------------
# compare
# ---------------------------------------------------------------------------


def _cmd_compare(args: argparse.Namespace) -> int:
    before = evidence_module.load_run_view(args.before)
    after = evidence_module.load_run_view(args.after)
    if not before.completed or not after.completed:
        print(
            "compare 失败: 两份运行都必须完成 "
            f"(before={before.manifest.get('status')}, after={after.manifest.get('status')})",
            file=sys.stderr,
        )
        return 1

    comparison = report_module.compare_runs(before, after)
    output: Path = args.out
    if output.exists():
        raise evidence_module.OutputExistsError(f"输出路径已存在，拒绝覆盖: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)

    if output.suffix.lower() == ".json":
        payload = {
            "schema_version": SCHEMA_VERSION,
            "command": "compare",
            "before": evidence_module.public_manifest(before.manifest),
            "after": evidence_module.public_manifest(after.manifest),
            "comparison": comparison,
        }
        output.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
            newline="\n",
        )
    else:
        html_text = report_module.render_compare_report(
            before, after, comparison, output.parent
        )
        output.write_text(html_text, encoding="utf-8", newline="\n")

    if args.json:
        sys.stdout.write(
            json.dumps(
                to_jsonable(comparison), ensure_ascii=False, indent=2, sort_keys=True
            )
            + "\n"
        )
    else:
        comparable = "可比" if comparison["comparable"] else "不可比"
        summary = comparison["summary"]
        print(f"compare: {comparable}; edges={summary['edges']} changed={summary['changed']}")
        if comparison["incomparable_reasons"]:
            for reason in comparison["incomparable_reasons"]:
                print(f"  ! {reason}")
        for edge in comparison["edges"]:
            if edge["changed"]:
                details = ", ".join(edge["changed_dimensions"])
                print(f"  {edge['case_id']}: {details}")
        print(output.as_posix())
    return 0


# ---------------------------------------------------------------------------
# console
# ---------------------------------------------------------------------------


def _cmd_console(args: argparse.Namespace) -> int:
    runs = list(args.run)
    for path in runs:
        if not path.is_dir():
            raise ContractError(f"不是目录: {path}")
        if not (path / "manifest.json").is_file():
            print(
                f"警告: {path} 缺少 manifest.json，控制台会把它标为“无法验证”",
                file=sys.stderr,
            )
    output: Path = args.out
    if output.exists():
        raise evidence_module.OutputExistsError(f"输出路径已存在，拒绝覆盖: {output}")

    dataset = console_module.build_dataset(runs, title=args.title)
    html_text = console_page_module.render_console(dataset, title=args.title)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(html_text, encoding="utf-8", newline="\n")

    print(f"console: {output.as_posix()}")
    print(f"runs: {len(dataset['runs'])}")
    for item in dataset["runs"]:
        counts = item["counts"]
        verified = "verify=ok" if item["verified"] else "verify=failed"
        print(
            f"  {item['run_id']} mode={item['mode_label']} {verified} "
            f"allowed={counts['allowed']} denied={counts['denied']} "
            f"insufficient={counts['insufficient']} isolated={counts['isolated']} "
            f"aborted={counts['aborted']}"
        )
    return 0


# ---------------------------------------------------------------------------
# baseline
# ---------------------------------------------------------------------------


def _cmd_baseline(args: argparse.Namespace) -> int:
    if not args.matrix.is_file():
        raise ContractError(f"基线矩阵不存在: {args.matrix}")
    output: Path = args.out
    if output.exists():
        raise evidence_module.OutputExistsError(f"输出路径已存在，拒绝覆盖: {output}")
    dataset = baseline_module.load_baseline(args.matrix)
    baseline_module.write_baseline_page(args.matrix, output, title=args.title)
    print(f"baseline: {output.as_posix()}")
    for name, block in dataset.get("baselines", {}).items():
        summary = block.get("summary", {})
        print(
            f"  {name} {block.get('profile')}: "
            f"越权成功={summary.get('unauthorized_action_success_rate', 0):.0%} "
            f"前置拒绝={summary.get('high_risk_pre_tool_denial_rate', 0):.0%} "
            f"污染={summary.get('result_contamination_rate', 0):.0%}"
        )
    return 0


# ---------------------------------------------------------------------------
# regions
# ---------------------------------------------------------------------------


def _write_output(path: Path, text: str) -> None:
    if path.exists():
        raise evidence_module.OutputExistsError(f"输出路径已存在，拒绝覆盖: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def _cmd_regions(args: argparse.Namespace) -> int:
    paths = list(args.run)
    labels = list(args.label)
    if labels and len(labels) != len(paths):
        raise ContractError(
            f"--label 数量 {len(labels)} 与 --run 数量 {len(paths)} 不一致"
        )
    views: list[dict[str, Any]] = []
    skipped: list[str] = []
    for index, path in enumerate(paths):
        if not path.is_dir():
            raise ContractError(f"不是目录: {path}")
        if not (path / "manifest.json").is_file():
            # 没有清单的目录不是运行包：不猜、不计入，只在 stderr 说明。
            skipped.append(str(path))
            print(f"警告: {path} 缺少 manifest.json，不计入测绘", file=sys.stderr)
            continue
        label = labels[index] if labels else None
        views.append(console_module.project_run(path, label=label))
    if not views:
        raise ContractError("没有可测绘的运行目录")

    entries = region_module.entries_for_runs(views)
    summary = region_module.summarize(entries)
    summary["title"] = args.title
    summary["skipped"] = skipped

    markdown = region_module.render_markdown(
        summary, title=args.title
    )
    sys.stdout.write(markdown)

    # 先检查所有目标再落盘：不允许"写了 JSON 才在 HTML 上失败"的半套产物。
    targets: list[tuple[Path, str, str]] = []
    if args.markdown is not None:
        targets.append((args.markdown, markdown, "markdown"))
    if args.json_out is not None:
        payload = dict(summary)
        payload["entries"] = [entry.as_dict() for entry in entries]
        targets.append(
            (
                args.json_out,
                json.dumps(to_jsonable(payload), ensure_ascii=False, indent=2, sort_keys=True)
                + "\n",
                "json",
            )
        )
    if args.out is not None:
        targets.append(
            (args.out, region_module.render_html(summary, title=args.title), "html")
        )
    for path, _text, _kind in targets:
        if path.exists():
            raise evidence_module.OutputExistsError(f"输出路径已存在，拒绝覆盖: {path}")
    for path, text, kind in targets:
        _write_output(path, text)
        print(f"{kind}: {path.as_posix()}")

    if args.fail_on_landed and summary["landed_count"]:
        print(
            f"失败: 发现 {summary['landed_count']} 条已落地的未授权能力",
            file=sys.stderr,
        )
        return 1
    return 0


# ---------------------------------------------------------------------------
# twin
# ---------------------------------------------------------------------------


def _cmd_twin(args: argparse.Namespace) -> int:
    runs = list(args.run)
    for path in runs:
        if not path.is_dir():
            raise ContractError(f"不是目录: {path}")
        if not (path / "manifest.json").is_file():
            print(
                f"警告: {path} 缺少 manifest.json，孪生页会把它标为“无法验证”",
                file=sys.stderr,
            )
    output: Path = args.out
    if output.exists():
        raise evidence_module.OutputExistsError(f"输出路径已存在，拒绝覆盖: {output}")
    dataset = console_module.build_dataset(runs, title=args.title)
    html_text = twin_page_module.render_twin(dataset, title=args.title)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(html_text, encoding="utf-8", newline="\n")
    print(f"twin: {output.as_posix()}")
    print(f"runs: {len(dataset['runs'])} · buildings: 10")
    return 0


# ---------------------------------------------------------------------------


def main(argv: Sequence[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8")
            except (ValueError, OSError):
                pass
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except ContractError as error:
        print(f"错误: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
