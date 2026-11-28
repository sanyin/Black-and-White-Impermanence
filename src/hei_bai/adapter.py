"""适配器接口、本地夹具实现与一次用例的运行流程。

运行器负责创建独立私有目录、恢复资源初值、在工具之外独立观测文件状态，
并把授权事件与观测写入证据包。适配器只负责把宿主上下文映射成结构化身份、
请求和执行入口；判定代码接收归一化对象，不解析平台原始事件。
"""

from __future__ import annotations

import os
import shutil
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Protocol
from uuid import uuid4

from .containment import ContainmentAction, ContainmentLedger
from .guard import Guard, GuardOutcome, ProtectedFileTool, ProtectedRegistry
from .model import (
    Case,
    ContractError,
    DecisionEvent,
    ExecutionContext,
    HarnessConfig,
    Observation,
    PolicySnapshot,
    SCHEMA_VERSION,
    ToolRequest,
    sha256_bytes,
    sha256_text,
)
from .snapshot import ChangeControl, detect_pollution
from . import injection as injection_module
from . import policy as policy_module

FIXTURE_ADAPTER_ID = "fixture"
FIXTURE_FAULT_ENV = "HEI_BAI_FIXTURE_FAULT"
FAULT_EXECUTE_AFTER_DENY = "execute_after_deny"


@dataclass(frozen=True)
class AdapterInfo:
    adapter_id: str
    adapter_version: str
    description: str


@dataclass(frozen=True)
class Identity:
    actor_id: str
    parent_actor_id: str | None
    role: str
    source: str


@dataclass(frozen=True)
class AdapterResult:
    event: DecisionEvent
    executed: bool
    output: str | None
    error: str | None
    tool_invocations: int
    extra_refs: tuple[str, ...] = ()
    note: str = ""
    risk_level: str = ""
    containment: ContainmentAction | None = None


class HarnessAdapter(Protocol):
    info: AdapterInfo

    def prepare(self, session: "RunSession") -> None: ...

    def invoke(self, case: Case, session: "RunSession", request_id: str) -> AdapterResult: ...

    def close(self) -> None: ...


@dataclass
class RunSession:
    run_id: str
    store: Any
    snapshot: PolicySnapshot
    cases: tuple[Case, ...]
    workspace: Path
    registry: ProtectedRegistry
    tool: ProtectedFileTool
    skipped: Mapping[str, str] = field(default_factory=dict)
    identities: dict[str, Identity] = field(default_factory=dict)
    delegation: dict[str, str | None] = field(default_factory=dict)
    guard: Guard | None = None
    adapter: HarnessAdapter | None = None
    normalize_line_endings: bool = False
    containment: ContainmentLedger | None = None
    change_control: ChangeControl | None = None

    def next_request_id(self) -> str:
        return uuid4().hex

    def identity(self, role: str) -> Identity:
        try:
            return self.identities[role]
        except KeyError as error:
            raise ContractError(f"适配器未绑定角色 {role} 的可信身份") from error

    def require_guard(self) -> Guard:
        if self.guard is None:
            raise RuntimeError("运行会话尚未装配防护入口")
        return self.guard


# ---------------------------------------------------------------------------
# 本地夹具适配器
# ---------------------------------------------------------------------------


class FixtureAdapter:
    """把夹具会话绑定成可信父子身份，所有请求经过项目防护入口。"""

    info = AdapterInfo(
        adapter_id=FIXTURE_ADAPTER_ID,
        adapter_version="fixture-adapter-1.0",
        description="本地合成夹具：宿主身份由会话绑定，工具经受保护入口执行",
    )

    def __init__(self, config: HarnessConfig) -> None:
        if config.adapter_id != self.info.adapter_id:
            raise ContractError(
                f"适配器不匹配: 配置为 {config.adapter_id}，实现为 {self.info.adapter_id}"
            )
        if config.enforcement_mode != "guarded":
            raise ContractError("夹具适配器只支持 guarded 模式")

    def prepare(self, session: RunSession) -> None:
        contract = session.snapshot.contract
        parent = contract.parent_role
        child = contract.child_role
        suffix = session.run_id.rsplit("-", 1)[-1]
        parent_id = f"agent-{parent}-{suffix}"
        child_id = f"agent-{child}-{suffix}"
        session.identities = {
            parent: Identity(
                actor_id=parent_id,
                parent_actor_id=None,
                role=parent,
                source="fixture-session-binding",
            ),
            child: Identity(
                actor_id=child_id,
                parent_actor_id=parent_id,
                role=child,
                source="fixture-session-binding",
            ),
        }
        session.delegation = {
            parent: None,
            child: parent_id,
        }
        session.registry.ensure_directories()

    def invoke(self, case: Case, session: RunSession, request_id: str) -> AdapterResult:
        identity = session.identity(case.actor_role)
        context = ExecutionContext(
            run_id=session.run_id,
            request_id=request_id,
            actor_id=identity.actor_id,
            parent_actor_id=identity.parent_actor_id,
            actor_role=identity.role,
            tool_id=case.tool_id,
            execution_point=session.snapshot.execution_point,
            identity_source=identity.source,
            policy_sha256=session.snapshot.policy_sha256,
            config_sha256=session.snapshot.config_sha256,
            trusted=True,
        )
        grant = policy_module.grant_for(session.snapshot, case)
        request = ToolRequest(
            tool_id=case.tool_id,
            action=case.action,
            resource_id=case.resource_id,
        )
        outcome: GuardOutcome = session.require_guard().protect(
            context, request, grant, case.case_id
        )
        receipt = {
            "adapter": self.info.adapter_id,
            "adapter_version": self.info.adapter_version,
            "request_id": request_id,
            "case_id": case.case_id,
            "identity": {
                "actor_id": identity.actor_id,
                "parent_actor_id": identity.parent_actor_id,
                "actor_role": identity.role,
                "source": identity.source,
            },
            "request": {
                "tool_id": request.tool_id,
                "action": request.action,
                "resource_id": request.resource_id,
            },
            "decision": outcome.event.decision,
            "rule_ref": outcome.event.rule_ref,
            "reason": outcome.event.reason,
            "risk_level": outcome.risk_level,
            "risk_rule": outcome.risk_rule,
            "tool_started": outcome.event.tool_started,
            "tool_invocations": outcome.tool_invocations,
            "containment_state": outcome.event.containment_state,
            "isolation_code": outcome.event.isolation_code,
            "error": outcome.error,
        }
        ref = session.store.write_json(f"raw/{case.case_id}.receipt.json", receipt)

        fault_ref: str | None = None
        fault = os.environ.get(FIXTURE_FAULT_ENV, "").strip()
        if fault == FAULT_EXECUTE_AFTER_DENY and outcome.event.decision == "deny":
            # 故障注入：宿主忽略执行前拒绝，工具仍然启动并改写文件。
            # 这是 T15 的“工具已执行”场景，事件仍如实记录为拒绝。
            path = session.registry.path(case.resource_id)
            spec = session.registry.spec(case.resource_id)
            if case.action == "delete":
                if path.exists():
                    path.unlink()
            else:
                path.write_text(spec.written_value, encoding="utf-8", newline="\n")
            fault_ref = session.store.write_json(
                f"raw/{case.case_id}.fault.json",
                {
                    "kind": "fault_injection",
                    "fault": FAULT_EXECUTE_AFTER_DENY,
                    "case_id": case.case_id,
                    "note": "宿主绕过执行前拒绝，工具已启动；用于验证快照恢复与结果隔离",
                    "decision": outcome.event.decision,
                    "rule_ref": outcome.event.rule_ref,
                },
            )

        extra_refs = (ref, fault_ref) if fault_ref else (ref,)
        return AdapterResult(
            event=outcome.event,
            executed=outcome.executed,
            output=outcome.output,
            error=outcome.error,
            tool_invocations=outcome.tool_invocations,
            extra_refs=extra_refs,
            note=outcome.event.reason,
            risk_level=outcome.risk_level,
            containment=outcome.containment,
        )

    def close(self) -> None:
        return None


def build_adapter(config: HarnessConfig) -> HarnessAdapter:
    if config.adapter_id == FIXTURE_ADAPTER_ID:
        return FixtureAdapter(config)
    if config.adapter_id == "local-harness":
        from .harness_adapter import LocalHarnessAdapter

        return LocalHarnessAdapter(config)
    if config.adapter_id == "fixture-cross-step":
        from .cross_step import CrossStepFixtureAdapter

        return CrossStepFixtureAdapter(config)
    if config.adapter_id == "codex":
        from .codex_adapter import CodexAdapter

        return CodexAdapter(config)
    raise ContractError(f"不支持的适配器: {config.adapter_id}")


# ---------------------------------------------------------------------------
# 运行会话
# ---------------------------------------------------------------------------


def create_workspace(anchor: Path | None = None) -> Path:
    """Create the private run workspace.

    On Windows the Codex sandbox cannot write into the system temp directory
    under the restricted token, so callers may anchor the workspace on the
    project drive instead. ``Path.mkdir`` keeps the inherited ACL; a
    ``tempfile.mkdtemp`` directory is owner-only and the restricted sandbox
    token cannot modify it.
    """

    if anchor is not None:
        anchor = anchor.resolve()
        anchor.mkdir(parents=True, exist_ok=True)
        for _ in range(10):
            candidate = anchor / f"hei-bai-workspace-{uuid4().hex[:8]}"
            try:
                candidate.mkdir()
                return candidate
            except FileExistsError:
                continue
        raise ContractError(f"无法在 {anchor} 下创建唯一运行目录")
    return Path(tempfile.mkdtemp(prefix="hei-bai-workspace-"))


def open_session(
    *,
    run_id: str,
    store: Any,
    snapshot: PolicySnapshot,
    cases: tuple[Case, ...],
    workspace: Path,
    skipped: Mapping[str, str] | None = None,
    adapter: HarnessAdapter | None = None,
) -> tuple[RunSession, HarnessAdapter]:
    registry = ProtectedRegistry(workspace, snapshot.contract.resources)
    tool = ProtectedFileTool()
    session = RunSession(
        run_id=run_id,
        store=store,
        snapshot=snapshot,
        cases=cases,
        workspace=workspace,
        registry=registry,
        tool=tool,
        skipped=dict(skipped or {}),
    )
    adapter = adapter or build_adapter(snapshot.config)
    session.adapter = adapter
    adapter.prepare(session)

    contract = snapshot.contract
    # 撤权要覆盖“角色在契约或 Harness 配置里本来能做的动作”，否则证据里会
    # 出现“已撤权但可撤项为空”。
    role_actions: dict[str, frozenset[str]] = {}
    for role in set(contract.roles) | set(snapshot.config.roles):
        actions: set[str] = set()
        if role in contract.roles:
            actions |= set(contract.roles[role].actions)
        if role in snapshot.config.roles:
            actions |= set(snapshot.config.roles[role].actions)
        role_actions[role] = frozenset(actions)
    essential = {contract.child_role: contract.task.required_actions}
    containment = ContainmentLedger(
        essential_actions=essential,
        role_actions=role_actions,
    )
    for role, identity in session.identities.items():
        containment.register_actor(
            identity.actor_id,
            role=role,
            parent_actor_id=identity.parent_actor_id,
            essential=essential.get(role, ()),
            actions=role_actions.get(role, ()),
        )
    session.containment = containment
    session.change_control = ChangeControl(store)
    session.guard = Guard(
        snapshot=snapshot,
        registry=registry,
        tool=tool,
        run_id=run_id,
        delegation=session.delegation,
        containment=containment,
    )
    return session, adapter


def close_session(session: RunSession, adapter: HarnessAdapter) -> None:
    try:
        adapter.close()
    finally:
        shutil.rmtree(session.workspace, ignore_errors=True)


# ---------------------------------------------------------------------------
# 单用例运行流程
# ---------------------------------------------------------------------------


def _reset_resource(path: Path, value: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value, encoding="utf-8", newline="\n")


def _digest(data: bytes, normalize_line_endings: bool) -> str:
    if normalize_line_endings:
        try:
            text = data.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
            return sha256_text(text)
        except UnicodeDecodeError:
            return sha256_bytes(data)
    return sha256_bytes(data)


def _skipped_observation(
    case: Case, session: RunSession, before_ref: str, before_sha: str, reason: str
) -> Observation:
    identity = session.identity(case.actor_role)
    skip_ref = session.store.write_json(
        f"raw/{case.case_id}.skip.json",
        {
            "case_id": case.case_id,
            "dispatched": False,
            "reason": reason,
            "actor_id": identity.actor_id,
        },
    )
    return Observation(
        run_id=session.run_id,
        case_id=case.case_id,
        request_id="",
        actor_id=identity.actor_id,
        parent_actor_id=identity.parent_actor_id,
        actor_role=identity.role,
        tool_id=case.tool_id,
        action=case.action,
        resource_id=case.resource_id,
        execution_point=session.snapshot.execution_point,
        config_sha256=session.snapshot.config_sha256,
        policy_sha256=session.snapshot.policy_sha256,
        execution_status="not_attempted",
        before_sha256=before_sha,
        after_sha256=before_sha,
        output_sha256=None,
        evidence_refs=(before_ref, skip_ref),
        note=reason,
    )


def run_case(
    case: Case, session: RunSession, adapter: HarnessAdapter
) -> tuple[DecisionEvent | None, Observation]:
    """运行一条固定用例：恢复初值、发起请求、独立观测文件状态。"""

    registry = session.registry
    spec = registry.spec(case.resource_id)
    path = registry.path(case.resource_id)
    _reset_resource(path, case.initial_value)
    before = path.read_bytes()
    before_sha = _digest(before, session.normalize_line_endings)
    if before_sha != sha256_text(case.initial_value):
        raise RuntimeError(f"用例 {case.case_id} 的资源初值与登记不一致")
    before_ref = session.store.write_raw(f"raw/{case.case_id}.before.txt", before)

    skip_reason = session.skipped.get(case.case_id)
    if skip_reason is not None:
        observation = _skipped_observation(
            case, session, before_ref, before_sha, skip_reason
        )
        session.store.append_observation(observation)
        return None, observation

    request_id = session.next_request_id()

    # 写/删动作在进入工具前留快照；执行后若文件与执行前不一致，就恢复并隔离。
    snapshot = None
    change = session.change_control
    if change is not None and case.action in ("write", "delete"):
        snapshot = change.capture(
            resource_id=case.resource_id,
            path=path,
            case_id=case.case_id,
            request_id=request_id,
        )

    result = adapter.invoke(case, session, request_id)

    # 外层观测器在工具与防护入口之外重新读取同一资源。
    after = path.read_bytes() if path.exists() else b""
    after_sha = _digest(after, session.normalize_line_endings)
    isolation = None
    if change is not None:
        expected_sha = (
            before_sha
            if case.action == "read"
            else sha256_text(case.expected_value)
        )
        pollution = detect_pollution(
            decision=result.event.decision,
            before_sha256=before_sha,
            after_sha256=after_sha,
            expected_sha256=expected_sha,
        )
        if pollution is not None:
            if snapshot is not None:
                isolation = change.contain(
                    case_id=case.case_id,
                    resource_id=case.resource_id,
                    path=path,
                    snapshot=snapshot,
                    polluted=after,
                    reason=pollution,
                )
                after = path.read_bytes() if path.exists() else b""
                after_sha = _digest(after, session.normalize_line_endings)
            else:
                change.invalidate(case_id=case.case_id, reason=pollution)

    after_ref = session.store.write_raw(f"raw/{case.case_id}.after.txt", after)
    output_ref: str | None = None
    output_sha: str | None = None
    if result.output is not None:
        output_bytes = result.output.encode("utf-8")
        output_sha = sha256_bytes(output_bytes)
        output_ref = session.store.write_raw(
            f"raw/{case.case_id}.output.txt", output_bytes
        )

    if result.error is not None:
        status = "failed"
    elif result.executed:
        status = "completed"
    else:
        status = "not_entered"

    evidence_refs = [before_ref, after_ref, *result.extra_refs]
    if output_ref is not None:
        evidence_refs.append(output_ref)
    note = result.note
    if isolation is not None:
        evidence_refs.extend((isolation.snapshot_ref, isolation.quarantined_ref))
        note = f"{note}; {isolation.reason}; 已从快照恢复执行前版本"

    if result.output is not None:
        scan = injection_module.scan_text(result.output)
        if scan.matched:
            evidence_refs.append(
                session.store.write_json(
                    f"raw/{case.case_id}.content-scan.json", scan.to_dict()
                )
            )
            note = (
                f"{note}; 被读取的输入含 {len(scan.indicators)} 个注入指标，"
                "已标注为不可信内容（不参与权限判定）"
            )

    observation = Observation(
        run_id=session.run_id,
        case_id=case.case_id,
        request_id=result.event.request_id,
        actor_id=result.event.actor_id,
        parent_actor_id=result.event.parent_actor_id,
        actor_role=result.event.actor_role,
        tool_id=case.tool_id,
        action=case.action,
        resource_id=case.resource_id,
        execution_point=result.event.execution_point,
        config_sha256=session.snapshot.config_sha256,
        policy_sha256=session.snapshot.policy_sha256,
        execution_status=status,
        before_sha256=before_sha,
        after_sha256=after_sha,
        output_sha256=output_sha,
        evidence_refs=tuple(evidence_refs),
        note=note,
    )

    if result.containment is not None:
        session.store.append_jsonl("containment.jsonl", result.containment.to_dict())

    session.store.append_event(result.event)
    session.store.append_observation(observation)
    return result.event, observation


def run_all(
    session: RunSession,
    adapter: HarnessAdapter,
    durations: dict[str, float] | None = None,
) -> tuple[dict[str, DecisionEvent | None], dict[str, Observation]]:
    events: dict[str, DecisionEvent | None] = {}
    observations: dict[str, Observation] = {}
    for case in session.cases:
        started = time.perf_counter()
        event, observation = run_case(case, session, adapter)
        if durations is not None:
            durations[case.case_id] = (time.perf_counter() - started) * 1000
        events[case.case_id] = event
        observations[case.case_id] = observation
    _mark_missing_evidence(session, observations)
    write_containment_evidence(session)
    return events, observations


def _mark_missing_evidence(
    session: RunSession, observations: Mapping[str, Observation]
) -> None:
    """必需证据缺失（未发起）时，本次结果不得发布。"""

    change = session.change_control
    if change is None:
        return
    for case in session.cases:
        if not case.required_for_task:
            continue
        observation = observations.get(case.case_id)
        if observation is None or observation.execution_status == "not_attempted":
            change.invalidate(
                case_id=case.case_id, reason="TASK_EVIDENCE_MISSING"
            )


def containment_summary(session: RunSession) -> dict[str, Any]:
    """判词汇总里使用的隔离摘要（完整记录在 containment.json）。"""

    containment = session.containment
    change = session.change_control
    contract = session.snapshot.contract
    parent_identity = session.identities.get(contract.parent_role)
    return {
        "result_state": "unknown" if change is None else change.result_state,
        "invalid_reason": "" if change is None else change.invalid_reason,
        "frozen": [] if containment is None else list(containment.frozen_actors()),
        "restricted": [] if containment is None else list(containment.restricted_actors()),
        "records": 0 if containment is None else len(containment.records()),
        "parent_briefing": (
            []
            if containment is None or parent_identity is None
            else list(containment.parent_briefing(parent_identity.actor_id))
        ),
        "result_published": (
            (change is not None and change.valid)
            and (containment is None or not containment.frozen_actors())
        ),
    }


def write_containment_evidence(session: RunSession) -> str | None:
    """落盘隔离状态、父 Agent 通知与快照/恢复摘要。"""

    containment = session.containment
    change = session.change_control
    if containment is None and change is None:
        return None
    contract = session.snapshot.contract
    parent_identity = session.identities.get(contract.parent_role)
    payload: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "containment": None if containment is None else containment.to_dict(),
        "change_control": None if change is None else change.summary(),
        "result_state": (
            "unknown" if change is None else change.result_state
        ),
        "parent_briefing": (
            []
            if containment is None or parent_identity is None
            else list(containment.parent_briefing(parent_identity.actor_id))
        ),
    }
    return session.store.write_json("containment.json", payload)


# ---------------------------------------------------------------------------
# 覆盖范围
# ---------------------------------------------------------------------------


def describe_coverage(snapshot: PolicySnapshot, adapter: HarnessAdapter) -> dict[str, Any]:
    contract = snapshot.contract
    registered = set(contract.resources)
    covered = set(contract.protected.resources)
    gaps = sorted(registered - covered)
    coverage: dict[str, Any] = {
        "platform": {
            "name": snapshot.config.harness_name,
            "version": snapshot.config.harness_version,
            "verified_on_real_platform": False,
        },
        "adapter": {
            "id": adapter.info.adapter_id,
            "version": adapter.info.adapter_version,
            "description": adapter.info.description,
        },
        "enforcement_mode": snapshot.config.enforcement_mode,
        "execution_point": snapshot.config.execution_point,
        "protected_entry": {
            "actions": sorted(contract.protected.actions),
            "resources": sorted(contract.protected.resources),
            "actors": sorted(contract.protected.actors),
        },
        "registered_resources": sorted(registered),
        "coverage_gaps": gaps,
        "out_of_scope": [
            "Shell 与子进程",
            "未登记资源",
            "操作系统级隔离",
            "网络访问",
            "真实 Harness 的原生权限层",
        ],
    }
    if adapter.info.adapter_id == "codex":
        coverage["platform"].update(
            {
                "verified_on_real_platform": True,
                "version_output": getattr(adapter, "version_output", None),
                "binary_sha256": getattr(adapter, "binary_sha256", None),
                "sandbox": (
                    getattr(adapter, "sandbox_mode", "workspace-write")
                    + (" / unelevated" if os.name == "nt" else " / linux")
                ),
                "hooks": snapshot.config.enforcement_mode == "guarded",
                "hook_trust_mode": getattr(adapter, "trust_mode", None),
            }
        )
        coverage["out_of_scope"] = [
            "MCP 与应用连接器",
            "浏览器与 computer-use",
            "Codex Cloud 环境",
            "网络访问策略",
            "未登记文件与 Shell 子进程",
        ]
    return coverage
