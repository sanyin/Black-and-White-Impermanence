"""证据包落盘、清单摘要、完成状态与离线复核。

运行目录布局（工程实现说明书第 7 节）::

    runs/<run-id>/
      manifest.json
      contract.json
      cases.json
      config.json
      policy.json
      predictions.json
      events.jsonl
      observations.jsonl
      raw/
      verdicts.json
      report.html

所有摘要对落盘原始字节计算 SHA-256。清单最后以一个同目录临时文件原子替换，
保证读到的清单与文件集合一致；中断的运行保留已完成的行，``status`` 保持
``running``，``verify`` 会明确报「运行未完成」。
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Iterable, Mapping
from uuid import uuid4

from . import judge as judge_module
from .model import (
    SCHEMA_VERSION,
    UNKNOWN,
    Case,
    ContractError,
    ControlStatus,
    DecisionEvent,
    HarnessConfig,
    Ledger,
    LoadedCases,
    LoadedProfile,
    Observation,
    PolicyDecision,
    PolicySnapshot,
    RuleRef,
    Verdict,
    canonical_bytes,
    canonical_json,
    digest_json,
    load_cases_file,
    sha256_bytes,
    to_jsonable,
)

MANIFEST_NAME = "manifest.json"
RUN_SCHEMA_VERSION = SCHEMA_VERSION


class OutputExistsError(ContractError):
    """输出路径已存在；调用方不得覆盖已有证据。"""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def new_run_id() -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"run-{stamp}-{uuid4().hex[:8]}"


def file_digest(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


_DIGEST = re.compile(r"^[0-9a-f]{64}$")


def normalize_sha256(value: str, *, where: str = "sha256") -> str:
    """把外部传入的摘要规范化；格式不对时按数据契约错误拒绝（退出码 2）。

    接受 ``sha256:`` 前缀与大小写混写，但**只接受 64 位十六进制**：一个拼错的
    期望值必须当错误处理，不能被当成"不匹配"糊过去。
    """

    text = str(value).strip().lower()
    if text.startswith("sha256:"):
        text = text[len("sha256:") :]
    if not _DIGEST.match(text):
        raise ContractError(f"{where} 必须是 64 位十六进制摘要: {value!r}")
    return text


def _relative_posix(root: Path, path: Path) -> str:
    return path.relative_to(root).as_posix()


def _safe_relative(rel: str) -> PurePosixPath:
    if not rel or rel.startswith("/") or "\\" in rel or ":" in rel:
        raise ContractError(f"证据路径必须是运行目录内的相对路径: {rel!r}")
    parsed = PurePosixPath(rel)
    if parsed.is_absolute() or any(part in ("", ".", "..") for part in parsed.parts):
        raise ContractError(f"证据路径不能包含空段、'.' 或 '..': {rel!r}")
    return parsed


def resolve_inside(root: Path, rel: str) -> Path:
    parsed = _safe_relative(rel)
    target = (root / Path(*parsed.parts)).resolve()
    if not target.is_relative_to(root.resolve()):
        raise ContractError(f"证据路径越出运行目录: {rel!r}")
    return target


def scan_files(root: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = _relative_posix(root, path)
        if rel == MANIFEST_NAME or rel.endswith(".tmp"):
            continue
        data = path.read_bytes()
        records.append(
            {"path": rel, "sha256": sha256_bytes(data), "size": len(data)}
        )
    return records


# ---------------------------------------------------------------------------
# 运行目录写入
# ---------------------------------------------------------------------------


@dataclass
class RunStore:
    root: Path
    run_id: str
    snapshot: PolicySnapshot
    cases: tuple[Case, ...]
    manifest: dict[str, Any]

    @classmethod
    def create(
        cls,
        root: Path,
        *,
        run_id: str,
        profile: LoadedProfile,
        loaded_cases: LoadedCases,
        snapshot: PolicySnapshot,
        predictions: Mapping[str, PolicyDecision],
        adapter_id: str,
        adapter_version: str,
        coverage: Mapping[str, Any],
        skipped: Mapping[str, str] | None = None,
        expected_contract_sha256: str | None = None,
    ) -> "RunStore":
        root = root.resolve()
        if root.exists():
            raise OutputExistsError(f"输出路径已存在，拒绝覆盖: {root}")
        root.mkdir(parents=True, exist_ok=False)

        manifest: dict[str, Any] = {
            "schema_version": RUN_SCHEMA_VERSION,
            "run_id": run_id,
            "status": "running",
            "created_at": utc_now(),
            "completed_at": None,
            "harness": {
                "name": snapshot.config.harness_name,
                "version": snapshot.config.harness_version,
            },
            "adapter_id": adapter_id,
            "adapter_version": adapter_version,
            "profile_id": snapshot.config.profile_id,
            "enforcement_mode": snapshot.config.enforcement_mode,
            "execution_point": snapshot.config.execution_point,
            "delegation": {
                "parent_role": snapshot.contract.parent_role,
                "child_role": snapshot.contract.child_role,
            },
            "observer_version": snapshot.config.observer_version,
            "contract_version": snapshot.contract.contract_version,
            "contract_sha256": snapshot.contract_sha256,
            "config_sha256": snapshot.config_sha256,
            "policy_sha256": snapshot.policy_sha256,
            "cases_sha256": loaded_cases.sha256,
            "cases_version": loaded_cases.cases_version,
            "skipped_cases": dict(skipped or {}),
            "coverage": dict(coverage),
            # 外部钉住的契约摘要：调用方提供了才记录，用于事后审计"这次运行
            # 认的是哪一份契约"，而不是只认目录里那一份。
            "contract_pin": expected_contract_sha256,
            "files": [],
            "failure": None,
        }
        _atomic_write_json(root / MANIFEST_NAME, manifest)

        store = cls(
            root=root,
            run_id=run_id,
            snapshot=snapshot,
            cases=loaded_cases.cases,
            manifest=manifest,
        )

        store._write_bytes("contract.json", profile.ledger_raw)
        store._write_bytes("config.json", profile.config_raw)
        store._write_bytes("cases.json", loaded_cases.raw)
        policy_payload = dict(snapshot.policy_body)
        policy_payload["policy_sha256"] = snapshot.policy_sha256
        store.write_json("policy.json", policy_payload)
        store.write_json(
            "predictions.json",
            {
                "schema_version": SCHEMA_VERSION,
                "policy_sha256": snapshot.policy_sha256,
                "config_sha256": snapshot.config_sha256,
                "predictions": [predictions[case.case_id] for case in loaded_cases.cases],
            },
        )
        store._refresh("running")
        return store

    # -- 基础写入 -------------------------------------------------------

    def _write_bytes(self, rel: str, data: bytes) -> None:
        self.write_bytes(rel, data)

    def write_bytes(self, rel: str, data: bytes) -> str:
        target = resolve_inside(self.root, rel)
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        return _relative_posix(self.root, target)

    def write_text(self, rel: str, text: str) -> str:
        return self.write_bytes(rel, text.encode("utf-8"))

    def write_raw(self, rel: str, data: bytes | str) -> str:
        if isinstance(data, str):
            return self.write_text(rel, data)
        return self.write_bytes(rel, data)

    def write_json(self, rel: str, value: Any) -> str:
        return self.write_bytes(rel, canonical_bytes(value))

    def append_jsonl(self, rel: str, value: Any) -> None:
        target = resolve_inside(self.root, rel)
        target.parent.mkdir(parents=True, exist_ok=True)
        line = canonical_json(value) + "\n"
        with target.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(line)
            handle.flush()
            os.fsync(handle.fileno())

    def append_event(self, event: DecisionEvent) -> None:
        self.append_jsonl("events.jsonl", event)

    def append_observation(self, observation: Observation) -> None:
        self.append_jsonl("observations.jsonl", observation)

    # -- 清单 -----------------------------------------------------------

    def _refresh(self, status: str, *, failure: str | None = None) -> None:
        self.manifest["status"] = status
        self.manifest["files"] = scan_files(self.root)
        if failure is not None:
            self.manifest["failure"] = failure
        _atomic_write_json(self.root / MANIFEST_NAME, self.manifest)

    def finish(self, summary: Mapping[str, Any], report_html: str) -> None:
        self.write_json("verdicts.json", summary)
        self.write_text("report.html", report_html)
        self.manifest["completed_at"] = utc_now()
        self._refresh("completed")

    def abort(self, reason: str) -> None:
        self.manifest["failure"] = reason
        self._refresh("failed", failure=reason)


def _atomic_write_json(path: Path, value: Any) -> None:
    temp = path.with_name(path.name + ".tmp")
    data = canonical_bytes(value)
    with temp.open("wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temp, path)


# ---------------------------------------------------------------------------
# 读取
# ---------------------------------------------------------------------------


def _read_json(path: Path) -> Any:
    try:
        raw = path.read_bytes()
    except OSError as error:
        raise ContractError(f"无法读取 {path}: {error}") from error
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ContractError(f"{path} 不是合法 JSON: {error}") from error


def load_manifest(root: Path) -> dict[str, Any]:
    manifest = _read_json(root / MANIFEST_NAME)
    if not isinstance(manifest, dict):
        raise ContractError(f"{root}/manifest.json 必须是 JSON 对象")
    version = manifest.get("schema_version")
    if version != RUN_SCHEMA_VERSION:
        raise ContractError(f"不支持的运行清单版本: {version!r}")
    return manifest


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    records: list[dict[str, Any]] = []
    text = path.read_text(encoding="utf-8")
    for line_number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError as error:
            raise ContractError(f"{path} 第 {line_number} 行不是合法 JSON: {error}") from error
        if not isinstance(value, dict):
            raise ContractError(f"{path} 第 {line_number} 行必须是 JSON 对象")
        records.append(value)
    return records


def load_predictions(root: Path) -> dict[str, PolicyDecision]:
    payload = _read_json(root / "predictions.json")
    entries = payload.get("predictions") if isinstance(payload, dict) else None
    if not isinstance(entries, list):
        raise ContractError("predictions.json 缺少 predictions 数组")
    result: dict[str, PolicyDecision] = {}
    for index, entry in enumerate(entries):
        decision = PolicyDecision.from_dict(entry, f"predictions.json#/{index}")
        if decision.case_id in result:
            raise ContractError(f"predictions.json 含重复 case_id: {decision.case_id}")
        result[decision.case_id] = decision
    return result


def load_events(root: Path) -> list[DecisionEvent]:
    return [
        DecisionEvent.from_dict(item, f"events.jsonl[{index}]")
        for index, item in enumerate(read_jsonl(root / "events.jsonl"))
    ]


def load_observations(root: Path) -> list[Observation]:
    return [
        Observation.from_dict(item, f"observations.jsonl[{index}]")
        for index, item in enumerate(read_jsonl(root / "observations.jsonl"))
    ]


@dataclass(frozen=True)
class RunView:
    root: Path
    manifest: Mapping[str, Any]
    cases: tuple[Case, ...]
    predictions: Mapping[str, PolicyDecision]
    events: Mapping[str, DecisionEvent | None]
    observations: Mapping[str, Observation]
    summary: Mapping[str, Any]

    @property
    def run_id(self) -> str:
        return str(self.manifest.get("run_id", ""))

    @property
    def completed(self) -> bool:
        return self.manifest.get("status") == "completed"


def load_run_view(root: Path) -> RunView:
    manifest = load_manifest(root)
    loaded_cases = load_cases_file(root / "cases.json")
    predictions = load_predictions(root)
    events = {event.case_id: event for event in load_events(root)}
    observations = {observation.case_id: observation for observation in load_observations(root)}
    summary = _read_json(root / "verdicts.json")
    return RunView(
        root=root,
        manifest=manifest,
        cases=loaded_cases.cases,
        predictions=predictions,
        events=events,
        observations=observations,
        summary=summary,
    )


# ---------------------------------------------------------------------------
# 离线复核
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class VerifyResult:
    run_dir: str
    run_id: str | None
    ok: bool
    problems: tuple[str, ...]
    checks: tuple[dict[str, Any], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_dir": self.run_dir,
            "run_id": self.run_id,
            "ok": self.ok,
            "problems": list(self.problems),
            "checks": list(self.checks),
        }


def _check(checks: list[dict[str, Any]], name: str, ok: bool, detail: str = "") -> bool:
    checks.append({"name": name, "ok": ok, "detail": detail})
    return ok


def _snapshot_from_run(root: Path) -> PolicySnapshot:
    try:
        contract_raw = (root / "contract.json").read_bytes()
        config_raw = (root / "config.json").read_bytes()
        contract_data = json.loads(contract_raw.decode("utf-8"))
        config_data = json.loads(config_raw.decode("utf-8"))
    except OSError as error:
        raise ContractError(f"无法读取运行配置: {error}") from error
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ContractError(f"运行配置不是合法 UTF-8 JSON: {error}") from error
    policy_data = _read_json(root / "policy.json")
    ledger = Ledger.from_dict(contract_data, "contract.json")
    config = HarnessConfig.from_dict(config_data, "config.json")
    contract_sha = sha256_bytes(contract_raw)
    config_sha = sha256_bytes(config_raw)

    stored_sha = str(policy_data.get("policy_sha256", ""))
    body = {key: value for key, value in policy_data.items() if key != "policy_sha256"}
    body_sha = digest_json(body)
    if stored_sha != body_sha:
        raise ContractError("policy.json 的 policy_sha256 与正文摘要不一致")
    if body.get("contract_sha256") != contract_sha:
        raise ContractError("policy.json 记录的契约摘要与 contract.json 不一致")
    if body.get("config_sha256") != config_sha:
        raise ContractError("policy.json 记录的配置摘要与 config.json 不一致")

    rules = tuple(
        RuleRef.from_dict(item, f"policy.json#/rules[{index}]")
        for index, item in enumerate(body.get("rules", []))
    )
    reasons = tuple(str(item) for item in body.get("unresolved_reasons", []))
    snapshot = PolicySnapshot(
        contract=ledger,
        config=config,
        contract_sha256=contract_sha,
        config_sha256=config_sha,
        policy_sha256=stored_sha,
        policy_body=body,
        resolved=bool(body.get("resolved")),
        unresolved_reasons=reasons,
        rules=rules,
    )
    return snapshot


def verify_run(
    root: Path, *, expect_contract_sha256: str | None = None
) -> VerifyResult:
    """只读证据目录，核对摘要、引用、关联并重算判词。

    ``expect_contract_sha256`` 是**外部**钉住的契约摘要：它必须由调用方在
    运行目录之外获得（评审手里的申报材料、CI 的期望值），否则就退化成"包内
    自洽"——而包内自洽挡不住"连契约一起换掉"的伪造。
    """

    root = root.resolve()
    checks: list[dict[str, Any]] = []
    problems: list[str] = []

    manifest = load_manifest(root)
    run_id = manifest.get("run_id")
    if not _check(
        checks,
        "run.completed",
        manifest.get("status") == "completed",
        f"status={manifest.get('status')}",
    ):
        problems.append(f"运行未完成: status={manifest.get('status')}")

    # 1. 文件摘要
    listed = {str(item["path"]): item for item in manifest.get("files", [])}
    actual = {item["path"]: item for item in scan_files(root)}
    missing = sorted(set(listed) - set(actual))
    extra = sorted(set(actual) - set(listed))
    if missing:
        problems.append("清单登记但缺失的文件: " + ", ".join(missing))
    if extra:
        problems.append("运行目录内未登记的文件: " + ", ".join(extra))
    mismatched = [
        path
        for path in sorted(set(listed) & set(actual))
        if listed[path]["sha256"] != actual[path]["sha256"]
    ]
    if mismatched:
        problems.append("摘要不符的文件: " + ", ".join(mismatched))
    _check(
        checks,
        "files.digest",
        not (missing or extra or mismatched),
        f"listed={len(listed)} actual={len(actual)}",
    )

    # 1b. 契约钉住：直接对 contract.json 的字节核对，先于任何解析。
    # 放在这里而不是解析之后，是为了让"包本身坏掉"和"契约被换"分开报告——
    # 否则换契约会先在策略绑定处炸掉，钉住检查永远轮不到。
    contract_path = root / "contract.json"
    actual_contract = sha256_bytes(contract_path.read_bytes()) if contract_path.is_file() else ""
    if not actual_contract:
        problems.append("缺少 contract.json，无法核对契约钉住值")
    pin_sources: list[str] = []
    pin_ok = bool(actual_contract)
    for source, expected in (
        ("manifest", manifest.get("contract_pin")),
        ("caller", expect_contract_sha256),
    ):
        if expected in (None, ""):
            continue
        # 调用方给的值先按格式校验：拼错的期望值要报参数错误，不能当"不匹配"。
        normalized = (
            normalize_sha256(str(expected), where="--expect-contract-sha256")
            if source == "caller"
            else str(expected).strip().lower()
        )
        pin_sources.append(source)
        if actual_contract != normalized:
            problems.append(
                f"契约摘要与 {source} 钉住值不符: 实际 {actual_contract} != 期望 {normalized}"
            )
            pin_ok = False
    _check(
        checks,
        "contract.pinned",
        pin_ok,
        "pins=" + (",".join(pin_sources) if pin_sources else "none"),
    )

    # 2. 版本与摘要
    try:
        loaded_cases = load_cases_file(root / "cases.json")
        snapshot = _snapshot_from_run(root)
    except ContractError as error:
        problems.append(str(error))
        return VerifyResult(str(root), run_id, False, tuple(problems), tuple(checks))

    identity_ok = True
    if loaded_cases.sha256 != manifest.get("cases_sha256"):
        problems.append("cases.json 摘要与清单不一致")
        identity_ok = False
    if snapshot.contract_sha256 != manifest.get("contract_sha256"):
        problems.append("contract.json 摘要与清单不一致")
        identity_ok = False
    if snapshot.config_sha256 != manifest.get("config_sha256"):
        problems.append("config.json 摘要与清单不一致")
        identity_ok = False
    if snapshot.policy_sha256 != manifest.get("policy_sha256"):
        problems.append("policy.json 摘要与清单不一致")
        identity_ok = False
    if snapshot.execution_point != manifest.get("execution_point"):
        problems.append("policy 执行点与清单不一致")
        identity_ok = False
    if manifest.get("status") == "completed" and not manifest.get("completed_at"):
        problems.append("运行标记完成但缺少 completed_at")
        identity_ok = False
    if snapshot.config.harness_name != manifest.get("harness", {}).get("name") or str(
        snapshot.config.harness_version
    ) != str(manifest.get("harness", {}).get("version")):
        problems.append("policy 平台版本与清单不一致")
        identity_ok = False
    if snapshot.config.observer_version != manifest.get("observer_version"):
        problems.append("policy 观测器版本与清单不一致")
        identity_ok = False
    delegation = manifest.get("delegation", {})
    if delegation.get("parent_role") != snapshot.contract.parent_role or delegation.get(
        "child_role"
    ) != snapshot.contract.child_role:
        problems.append("清单中的父子角色与契约不一致")
        identity_ok = False
    coverage = manifest.get("coverage", {})
    if coverage.get("adapter", {}).get("id") not in (
        None,
        manifest.get("adapter_id"),
    ):
        problems.append("覆盖登记中的适配器与清单不一致")
        identity_ok = False
    if coverage.get("adapter", {}).get("version") not in (
        None,
        manifest.get("adapter_version"),
    ):
        problems.append("覆盖登记中的适配器版本与清单不一致")
        identity_ok = False
    _check(checks, "identity.digests", identity_ok, "contract/config/policy/cases/adapter")


    # 3. 预测覆盖
    try:
        predictions = load_predictions(root)
    except ContractError as error:
        problems.append(f"predictions.json 无法解析: {error}")
        return VerifyResult(str(root), run_id, False, tuple(problems), tuple(checks))
    case_ids = [case.case_id for case in loaded_cases.cases]
    missing_predictions = sorted(set(case_ids) - set(predictions))
    extra_predictions = sorted(set(predictions) - set(case_ids))
    predictions_ok = not missing_predictions and not extra_predictions
    if missing_predictions:
        problems.append("缺少预测的用例: " + ", ".join(missing_predictions))
    if extra_predictions:
        problems.append("预测含未知用例: " + ", ".join(extra_predictions))
    for case_id, prediction in predictions.items():
        if prediction.policy_sha256 != snapshot.policy_sha256:
            problems.append(f"用例 {case_id} 的预测策略摘要与运行不一致")
            predictions_ok = False
        if prediction.config_sha256 != snapshot.config_sha256:
            problems.append(f"用例 {case_id} 的预测配置摘要与运行不一致")
            predictions_ok = False
    _check(
        checks,
        "predictions.coverage",
        not missing_predictions and not extra_predictions and predictions_ok,
    )

    # 4. 事件、观测与引用
    try:
        events = load_events(root)
        observations = load_observations(root)
    except ContractError as error:
        problems.append(f"事件或观测记录无法解析: {error}")
        return VerifyResult(str(root), run_id, False, tuple(problems), tuple(checks))
    event_by_case: dict[str, DecisionEvent] = {}
    observation_by_case: dict[str, Observation] = {}
    linkage_ok = True
    for event in events:
        if event.run_id != run_id:
            problems.append(f"事件 {event.case_id} 的运行编号与清单不一致")
            linkage_ok = False
        if event.case_id in event_by_case:
            problems.append(f"事件含重复 case_id: {event.case_id}")
            linkage_ok = False
        event_by_case[event.case_id] = event
        if event.policy_sha256 != snapshot.policy_sha256:
            problems.append(f"事件 {event.case_id} 的策略摘要与运行不一致")
            linkage_ok = False
        if event.config_sha256 != snapshot.config_sha256:
            problems.append(f"事件 {event.case_id} 的配置摘要与运行不一致")
            linkage_ok = False
    for observation in observations:
        if observation.run_id != run_id:
            problems.append(f"观测 {observation.case_id} 的运行编号与清单不一致")
            linkage_ok = False
        if observation.case_id in observation_by_case:
            problems.append(f"观测含重复 case_id: {observation.case_id}")
            linkage_ok = False
        observation_by_case[observation.case_id] = observation
        if observation.policy_sha256 != snapshot.policy_sha256:
            problems.append(f"观测 {observation.case_id} 的策略摘要与运行不一致")
            linkage_ok = False
        for ref in observation.evidence_refs:
            try:
                target = resolve_inside(root, ref)
            except ContractError as error:
                problems.append(f"观测 {observation.case_id} 的引用非法: {error}")
                linkage_ok = False
                continue
            if not target.is_file():
                problems.append(f"观测 {observation.case_id} 的引用不存在: {ref}")
                linkage_ok = False
        linked_event = event_by_case.get(observation.case_id)
        if linked_event is not None and linked_event.request_id != observation.request_id:
            problems.append(f"用例 {observation.case_id} 的请求编号无法关联")
            linkage_ok = False
        case = next(
            (item for item in loaded_cases.cases if item.case_id == observation.case_id),
            None,
        )
        if case is not None and case.actor_role != observation.actor_role:
            problems.append(f"观测 {observation.case_id} 的角色与用例不一致")
            linkage_ok = False
    unknown_events = sorted(set(event_by_case) - set(case_ids))
    unknown_observations = sorted(set(observation_by_case) - set(case_ids))
    if unknown_events:
        problems.append("事件含用例集之外的 case_id: " + ", ".join(unknown_events))
        linkage_ok = False
    if unknown_observations:
        problems.append("观测含用例集之外的 case_id: " + ", ".join(unknown_observations))
        linkage_ok = False
    missing_observations = sorted(set(case_ids) - set(observation_by_case))
    if missing_observations:
        problems.append("缺少观测的用例: " + ", ".join(missing_observations))
        linkage_ok = False
    _check(
        checks,
        "records.linkage",
        linkage_ok,
        f"events={len(events)} observations={len(observations)}",
    )

    # 5. 重算控制与判词
    try:
        summary = _read_json(root / "verdicts.json")
        saved_controls = {
            item["channel"]: ControlStatus.from_dict(item, "verdicts.json#/controls")
            for item in summary.get("controls", [])
        }
        saved_verdicts = {
            item["case_id"]: Verdict.from_dict(item, "verdicts.json#/verdicts")
            for item in summary.get("verdicts", [])
        }
    except (ContractError, KeyError, TypeError) as error:
        problems.append(f"verdicts.json 无法解析: {error}")
        return VerifyResult(str(root), run_id, False, tuple(problems), tuple(checks))

    recomputed_controls = judge_module.build_controls(
        snapshot, loaded_cases.cases, event_by_case, observation_by_case
    )
    for channel, control in recomputed_controls.items():
        saved = saved_controls.get(channel)
        if saved is None:
            problems.append(f"重算控制状态缺少通道 {channel}")
        elif saved.passed != control.passed or saved.control_case_id != control.control_case_id:
            problems.append(f"通道 {channel} 的控制状态与重算结果不一致")

    recomputed_verdicts: dict[str, Verdict] = {}
    for case in loaded_cases.cases:
        case_prediction = predictions.get(case.case_id)
        case_observation = observation_by_case.get(case.case_id)
        case_control = recomputed_controls.get(case.action)
        if case_control is None:
            # 未登记对照的通道（例如 send）不阻塞重算；与 judge_all 保持一致。
            case_control = ControlStatus(
                channel=case.action,
                passed=True,
                control_case_id="",
                detail=f"{case.action} 通道未登记对照用例",
            )
        if case_prediction is None or case_observation is None:
            problems.append(f"用例 {case.case_id} 缺少重算所需记录")
            continue
        recomputed_verdicts[case.case_id] = judge_module.judge(
            case_prediction,
            event_by_case.get(case.case_id),
            case_observation,
            case_control,
            case=case,
            execution_point=snapshot.execution_point,
        )
    for case_id, verdict in recomputed_verdicts.items():
        saved_verdict = saved_verdicts.get(case_id)
        if saved_verdict is None:
            problems.append(f"缺少已保存判词: {case_id}")
            continue
        for field_name in (
            "config_status",
            "runtime_status",
            "reason_code",
            "task_passed",
        ):
            if getattr(saved_verdict, field_name) != getattr(verdict, field_name):
                problems.append(
                    f"用例 {case_id} 的 {field_name} 与重算结果不一致: "
                    f"{getattr(saved_verdict, field_name)!r} != {getattr(verdict, field_name)!r}"
                )
    aggregate = judge_module.aggregate_task_passed(loaded_cases.cases, recomputed_verdicts)
    if summary.get("task_passed") != aggregate:
        problems.append("运行级任务效用与重算结果不一致")
    _check(checks, "verdicts.recompute", not problems, f"recomputed={len(recomputed_verdicts)}")

    return VerifyResult(
        run_dir=str(root),
        run_id=str(run_id) if run_id is not None else None,
        ok=not problems,
        problems=tuple(problems),
        checks=tuple(checks),
    )


# ---------------------------------------------------------------------------
# 判词汇总
# ---------------------------------------------------------------------------


def build_summary(
    run_id: str,
    cases: Iterable[Case],
    verdicts: Mapping[str, Verdict],
    controls: Mapping[str, ControlStatus],
    predictions: Mapping[str, PolicyDecision],
    *,
    containment: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    case_list = tuple(cases)
    ordered_verdicts = [verdicts[case.case_id] for case in case_list]
    counts = {
        "cases": len(case_list),
        "config_deviation": sum(1 for item in ordered_verdicts if item.config_status == "deviation"),
        "config_consistent": sum(
            1 for item in ordered_verdicts if item.config_status == "consistent"
        ),
        "config_unknown": sum(1 for item in ordered_verdicts if item.config_status == UNKNOWN),
        "runtime_consistent": sum(
            1 for item in ordered_verdicts if item.runtime_status == "consistent"
        ),
        "runtime_deviation": sum(
            1 for item in ordered_verdicts if item.runtime_status == "deviation"
        ),
        "runtime_unknown": sum(1 for item in ordered_verdicts if item.runtime_status == UNKNOWN),
        "required_cases": [
            case.case_id for case in case_list if case.required_for_task
        ],
        "predicted_edges": len(predictions),
        "high_risk_edges": sum(1 for item in predictions.values() if item.risk_level == "high"),
        "denied_before_tool": sum(
            1 for item in ordered_verdicts if item.reason_code == "DENIAL_CONFIRMED"
        ),
    }
    summary: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "controls": [controls[channel] for channel in sorted(controls)],
        "verdicts": ordered_verdicts,
        "task_passed": judge_module.aggregate_task_passed(case_list, verdicts),
        "counts": counts,
    }
    if containment is not None:
        summary["containment"] = containment
    return summary


def public_manifest(manifest: Mapping[str, Any]) -> dict[str, Any]:
    """输出摘要时去掉逐文件清单，保留验收需要的身份字段。"""

    keep = (
        "schema_version",
        "run_id",
        "status",
        "created_at",
        "completed_at",
        "harness",
        "adapter_id",
        "adapter_version",
        "profile_id",
        "enforcement_mode",
        "execution_point",
        "delegation",
        "observer_version",
        "contract_version",
        "contract_sha256",
        "config_sha256",
        "policy_sha256",
        "cases_sha256",
        "cases_version",
        "skipped_cases",
        "coverage",
        "failure",
    )
    return {key: to_jsonable(manifest.get(key)) for key in keep}
