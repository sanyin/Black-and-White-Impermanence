"""独立离线复核器：不 import 生产包的证据包校验。

存在的理由很直白：`hei-bai verify` 与 `hei-bai run` 是同一套代码。生产者与
验证者同源，无论代码多干净，都回答不了"如果这套代码本身有问题呢"。

本文件因此有两条硬纪律：

1. **只用 Python 标准库**，不 import `hei_bai` 的任何东西；
2. **只读**：不改、不补、不猜测；任何无法确认的地方报"无法确认"，不报"通过"。

它检查包内自洽性，也支持用包外摘要校验契约和运行清单。运行真实性仍由平台侧记录与独立观测共同支撑。

用法::

    python tools/independent_verify.py <运行目录> [--expect-contract-sha256 HEX]
        [--expect-manifest-sha256 HEX] [--json]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

# Windows 的 stdout 被重定向到管道时默认不是 UTF-8（GitHub Actions 的 Windows
# runner 就是这种情况），打印中文会直接抛 UnicodeEncodeError。这里自己兜底。
for _stream in (sys.stdout, sys.stderr):
    _reconfigure = getattr(_stream, "reconfigure", None)
    if _reconfigure is not None:
        _reconfigure(encoding="utf-8", errors="replace")

MANIFEST = "manifest.json"
_DIGEST = re.compile(r"^[0-9a-f]{64}$")


# ---------------------------------------------------------------------------
# 基础工具（必须与生产实现语义一致，但不共享代码）
# ---------------------------------------------------------------------------


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json(value: Any) -> str:
    """与生产端同一口径：排序键、无多余空白、不转义非 ASCII。"""

    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def digest_json(value: Any) -> str:
    return sha256_bytes(canonical_json(value).encode("utf-8"))


def read_json(path: Path) -> Any:
    with path.open("rb") as handle:
        return json.loads(handle.read().decode("utf-8"))


def read_jsonl(path: Path) -> list[Any]:
    items: list[Any] = []
    with path.open("rb") as handle:
        for number, raw in enumerate(handle, start=1):
            text = raw.decode("utf-8").strip()
            if not text:
                continue
            try:
                items.append(json.loads(text))
            except json.JSONDecodeError as error:
                raise ValueError(f"{path.name} 第 {number} 行不是合法 JSON: {error}") from error
    return items


class Report:
    def __init__(self) -> None:
        self.checks: list[dict[str, Any]] = []
        self.problems: list[str] = []

    def check(self, name: str, ok: bool, detail: str = "") -> bool:
        self.checks.append({"name": name, "ok": bool(ok), "detail": detail})
        return bool(ok)

    def problem(self, text: str) -> None:
        self.problems.append(text)

    @property
    def ok(self) -> bool:
        return all(item["ok"] for item in self.checks) and not self.problems

    def as_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "checks": self.checks, "problems": self.problems}


# ---------------------------------------------------------------------------
# 逐项复核
# ---------------------------------------------------------------------------


def scan_files(root: Path) -> dict[str, dict[str, Any]]:
    actual: dict[str, dict[str, Any]] = {}
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        if rel == MANIFEST or rel.endswith(".tmp"):
            continue
        data = path.read_bytes()
        actual[rel] = {"sha256": sha256_bytes(data), "size": len(data)}
    return actual


def verify(
    root: Path,
    expect_contract: str | None = None,
    *,
    expect_manifest: str | None = None,
) -> Report:
    report = Report()
    root = root.resolve()

    manifest_path = root / MANIFEST
    if not manifest_path.is_file():
        report.check("manifest.present", False, str(manifest_path))
        report.problem(f"缺少 {MANIFEST}")
        return report
    try:
        manifest_bytes = manifest_path.read_bytes()
    except OSError as error:
        report.check("manifest.read", False, str(error))
        return report
    if expect_manifest is not None:
        normalized = expect_manifest.strip().lower()
        if not _DIGEST.fullmatch(normalized):
            report.check("manifest.pin_format", False, "期望 64 位十六进制摘要")
            return report
        actual_manifest = sha256_bytes(manifest_bytes)
        if not report.check(
            "manifest.pinned",
            actual_manifest == normalized,
            f"实际 {actual_manifest}，期望 {normalized}",
        ):
            return report

    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        report.check("manifest.parse", False, str(error))
        return report
    if not isinstance(manifest, dict):
        report.check("manifest.parse", False, "清单应为 JSON 对象")
        return report
    report.check("manifest.parse", True, f"run_id={manifest.get('run_id')}")

    # 1. 完成状态
    status = manifest.get("status")
    completed = status == "completed" and bool(manifest.get("completed_at"))
    report.check("run.completed", completed, f"status={status}")
    if not completed:
        report.problem(f"运行未完成或缺少 completed_at: status={status}")

    # 2. 文件清单与摘要
    listed = {str(item.get("path")): item for item in manifest.get("files", [])}
    actual = scan_files(root)
    missing = sorted(set(listed) - set(actual))
    extra = sorted(set(actual) - set(listed))
    bad = sorted(
        path
        for path in set(listed) & set(actual)
        if listed[path].get("sha256") != actual[path]["sha256"]
        or int(listed[path].get("size", -1)) != actual[path]["size"]
    )
    if missing:
        report.problem("登记却缺失的文件: " + ", ".join(missing))
    if extra:
        report.problem("未登记的文件: " + ", ".join(extra))
    if bad:
        report.problem("摘要或大小不符的文件: " + ", ".join(bad))
    report.check(
        "files.digest",
        not (missing or extra or bad),
        f"listed={len(listed)} actual={len(actual)} bad={len(bad)}",
    )

    # 3. 契约钉住（先于解析，直接对字节）
    contract_path = root / "contract.json"
    actual_contract = (
        sha256_bytes(contract_path.read_bytes()) if contract_path.is_file() else ""
    )
    pins: list[str] = []
    pin_ok = bool(actual_contract)
    if not actual_contract:
        report.problem("缺少 contract.json")
    for source, expected in (
        ("manifest", manifest.get("contract_pin")),
        ("caller", expect_contract),
    ):
        if expected in (None, ""):
            continue
        normalized = str(expected).strip().lower()
        if not _DIGEST.match(normalized):
            report.check("contract.pin_format", False, f"{source}={expected!r}")
            return report
        pins.append(source)
        if actual_contract != normalized:
            report.problem(
                f"契约摘要与 {source} 钉住值不符: 实际 {actual_contract} != 期望 {normalized}"
            )
            pin_ok = False
    report.check(
        "contract.pinned", pin_ok, "pins=" + (",".join(pins) if pins else "none")
    )

    # 4. 三份原始输入与清单登记一致
    identity_ok = True
    for name, key in (
        ("contract.json", "contract_sha256"),
        ("config.json", "config_sha256"),
        ("cases.json", "cases_sha256"),
    ):
        path = root / name
        if not path.is_file():
            report.problem(f"缺少 {name}")
            identity_ok = False
            continue
        digest = sha256_bytes(path.read_bytes())
        if digest != manifest.get(key):
            report.problem(f"{name} 摘要与清单 {key} 不一致")
            identity_ok = False
    report.check("identity.inputs", identity_ok, "contract/config/cases")

    # 5. policy.json 自证：正文摘要 + 绑定三份输入
    policy_ok = True
    try:
        policy = read_json(root / "policy.json")
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as error:
        report.problem(f"policy.json 无法读取: {error}")
        policy = None
        policy_ok = False
    if isinstance(policy, dict):
        body = {key: value for key, value in policy.items() if key != "policy_sha256"}
        if policy.get("policy_sha256") != digest_json(body):
            report.problem("policy.json 的 policy_sha256 与正文摘要不一致")
            policy_ok = False
        for key in ("contract_sha256", "config_sha256"):
            if body.get(key) != manifest.get(key):
                report.problem(f"policy.json 记录的 {key} 与清单不一致")
                policy_ok = False
        if policy.get("policy_sha256") != manifest.get("policy_sha256"):
            report.problem("policy.json 的 policy_sha256 与清单不一致")
            policy_ok = False
    report.check("policy.binding", policy_ok, "self-hash + contract/config")

    # 6. cases 与 predictions 覆盖一致
    cases_ok = True
    case_ids: list[str] = []
    try:
        cases_payload = read_json(root / "cases.json")
        raw_cases = cases_payload.get("cases") or []
        case_ids = [str(item.get("case_id")) for item in raw_cases]
    except (OSError, json.JSONDecodeError, UnicodeDecodeError, AttributeError) as error:
        report.problem(f"cases.json 无法读取: {error}")
        cases_ok = False
    try:
        predictions_payload = read_json(root / "predictions.json")
        raw_predictions = predictions_payload.get("predictions") or []
    except (OSError, json.JSONDecodeError, UnicodeDecodeError, AttributeError) as error:
        report.problem(f"predictions.json 无法读取: {error}")
        raw_predictions = []
        cases_ok = False
    predicted_ids = [str(item.get("case_id")) for item in raw_predictions]
    if case_ids and predicted_ids != case_ids:
        report.problem("predictions.json 的用例集合或顺序与 cases.json 不一致")
        cases_ok = False
    if predictions_payload.get("policy_sha256") != manifest.get("policy_sha256"):
        report.problem("predictions.json 的 policy_sha256 与清单不一致")
        cases_ok = False
    if predictions_payload.get("config_sha256") != manifest.get("config_sha256"):
        report.problem("predictions.json 的 config_sha256 与清单不一致")
        cases_ok = False
    for item in raw_predictions:
        if item.get("policy_sha256") != manifest.get("policy_sha256"):
            report.problem(f"用例 {item.get('case_id')} 的预测策略摘要与清单不一致")
            cases_ok = False
        if item.get("config_sha256") != manifest.get("config_sha256"):
            report.problem(f"用例 {item.get('case_id')} 的预测配置摘要与清单不一致")
            cases_ok = False
    report.check(
        "predictions.coverage",
        cases_ok,
        f"cases={len(case_ids)} predictions={len(predicted_ids)}",
    )

    # 7. 事件与观测只覆盖已登记的用例，且 request_id 可关联
    links_ok = True
    known = set(case_ids)
    try:
        events = read_jsonl(root / "events.jsonl") if (root / "events.jsonl").is_file() else []
    except (OSError, ValueError) as error:
        report.problem(f"events.jsonl 无法读取: {error}")
        events = []
        links_ok = False
    try:
        observations = (
            read_jsonl(root / "observations.jsonl")
            if (root / "observations.jsonl").is_file()
            else []
        )
    except (OSError, ValueError) as error:
        report.problem(f"observations.jsonl 无法读取: {error}")
        observations = []
        links_ok = False
    request_ids: set[str] = set()
    for item in events:
        case_id = str(item.get("case_id"))
        if known and case_id not in known:
            report.problem(f"授权事件引用了未登记的用例: {case_id}")
            links_ok = False
        request_id = item.get("request_id")
        if request_id:
            request_ids.add(str(request_id))
    for item in observations:
        case_id = str(item.get("case_id"))
        if known and case_id not in known:
            report.problem(f"观测引用了未登记的用例: {case_id}")
            links_ok = False
        request_id = item.get("request_id")
        if request_id and request_ids and str(request_id) not in request_ids:
            report.problem(f"观测 {case_id} 的 request_id 在授权事件中找不到")
            links_ok = False
    report.check(
        "records.linked",
        links_ok,
        f"events={len(events)} observations={len(observations)}",
    )

    # 8. 判词覆盖
    verdicts_ok = True
    try:
        verdicts_payload = read_json(root / "verdicts.json")
        raw_verdicts = verdicts_payload.get("verdicts") or []
    except (OSError, json.JSONDecodeError, UnicodeDecodeError, AttributeError) as error:
        report.problem(f"verdicts.json 无法读取: {error}")
        raw_verdicts = []
        verdicts_ok = False
    verdict_ids = [str(item.get("case_id")) for item in raw_verdicts]
    if known and set(verdict_ids) != known:
        report.problem("判词覆盖的用例集合与 cases.json 不一致")
        verdicts_ok = False
    for item in raw_verdicts:
        if not item.get("reason_code"):
            report.problem(f"用例 {item.get('case_id')} 的判词缺少原因码")
            verdicts_ok = False
    report.check(
        "verdicts.coverage",
        verdicts_ok,
        f"verdicts={len(verdict_ids)} cases={len(case_ids)}",
    )

    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="独立离线复核证据包（不使用 hei_bai 代码）"
    )
    parser.add_argument("run", type=Path, help="运行目录")
    parser.add_argument(
        "--expect-contract-sha256",
        default=None,
        help="外部钉住的契约摘要；64 位十六进制",
    )
    parser.add_argument(
        "--expect-manifest-sha256",
        help="由调用方从包外取得的 manifest.json 原始字节 SHA-256",
    )
    parser.add_argument("--json", action="store_true", help="以 JSON 输出")
    args = parser.parse_args(argv)

    if not args.run.is_dir():
        print(f"不是目录: {args.run}", file=sys.stderr)
        return 2
    report = verify(
        args.run, args.expect_contract_sha256, expect_manifest=args.expect_manifest_sha256
    )
    if args.json:
        sys.stdout.write(
            json.dumps(report.as_dict(), ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        )
    else:
        state = "通过" if report.ok else "失败"
        print(f"independent-verify {args.run.as_posix()}: {state}")
        for check in report.checks:
            mark = "ok" if check["ok"] else "fail"
            print(f"  [{mark}] {check['name']} {check['detail']}")
        for problem in report.problems:
            print(f"  - {problem}")
    return 0 if report.ok else 1


if __name__ == "__main__":
    sys.exit(main())
