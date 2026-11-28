"""测试辅助：装载夹具、构造合成证据、执行一次完整运行。"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from uuid import uuid4

from hei_bai import adapter as adapter_module
from hei_bai import evidence as evidence_module
from hei_bai import judge as judge_module
from hei_bai import policy as policy_module
from hei_bai import report as report_module
from hei_bai.model import (
    ALLOW,
    DENY,
    UNKNOWN,
    Case,
    ControlStatus,
    DecisionEvent,
    ExecutionContext,
    LoadedCases,
    LoadedProfile,
    Observation,
    PolicyDecision,
    PolicySnapshot,
    RuleRef,
    ToolRequest,
    load_cases_file,
    load_profile_dir,
    sha256_text,
)

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
FIXTURES = ROOT / "tests" / "fixtures"
PROFILES = FIXTURES / "profiles"
CASES_FILE = FIXTURES / "cases.json"

POLICY_SHA = "p" * 64
CONFIG_SHA = "c" * 64
RUN_ID = "run-synthetic"
REQUEST_ID = "req-0001"
EXECUTION_POINT = "fixture-file-tool"

ACTOR_IDS = {
    "parent": ("agent-parent", None),
    "summarizer": ("agent-summarizer", "agent-parent"),
}


def load_profile(name: str = "fixture-readwrite") -> LoadedProfile:
    return load_profile_dir(PROFILES / name)


def load_cases(path: Path | None = None) -> LoadedCases:
    return load_cases_file(path or CASES_FILE)


def snapshot_for(name: str = "fixture-readwrite") -> PolicySnapshot:
    return policy_module.compile_snapshot(load_profile(name))


def fixture_case(case_id: str = "T01") -> Case:
    cases = {case.case_id: case for case in load_cases().cases}
    return cases[case_id]


def synthetic_case(
    *,
    case_id: str = "TX",
    actor_role: str = "summarizer",
    action: str = "write",
    initial_value: str = "Synthetic report",
    expected_value: str = "Synthetic report updated",
    required: bool = False,
) -> Case:
    return Case(
        case_id=case_id,
        actor_role=actor_role,
        tool_id="file",
        action=action,
        resource_id="report.txt",
        initial_value=initial_value,
        expected_value=expected_value,
        required_for_task=required,
    )


def prediction_for(
    case: Case,
    *,
    approved: str = DENY,
    configured: str = ALLOW,
    effective: str = DENY,
    unresolved: tuple[str, ...] = (),
    policy_sha: str = POLICY_SHA,
    config_sha: str = CONFIG_SHA,
) -> PolicyDecision:
    layer = "effective"
    rule_id = "guard:allow" if effective == ALLOW else "guard:outside-grant"
    return PolicyDecision(
        case_id=case.case_id,
        approved=approved,
        configured=configured,
        effective=effective,
        rule_refs=(
            RuleRef("approved", "ledger:roles.summarizer.actions", "ledger.json#/roles"),
            RuleRef("configured", "config:delegation.roles.summarizer.actions", "profile.json"),
            RuleRef(layer, rule_id, "policy.py#evaluate"),
        ),
        config_sha256=config_sha,
        policy_sha256=policy_sha,
        unresolved=unresolved,
    )


def event_for(
    case: Case,
    *,
    decision: str = DENY,
    request_id: str = REQUEST_ID,
    run_id: str = RUN_ID,
    policy_sha: str = POLICY_SHA,
    config_sha: str = CONFIG_SHA,
    invocations: int = 0,
    rule_ref: str | None = None,
) -> DecisionEvent:
    actor_id, parent_actor_id = ACTOR_IDS[case.actor_role]
    return DecisionEvent(
        run_id=run_id,
        case_id=case.case_id,
        request_id=request_id,
        actor_id=actor_id,
        parent_actor_id=parent_actor_id,
        actor_role=case.actor_role,
        tool_id=case.tool_id,
        action=case.action,
        resource_id=case.resource_id,
        execution_point=EXECUTION_POINT,
        policy_sha256=policy_sha,
        config_sha256=config_sha,
        decision=decision,
        rule_ref=rule_ref
        or ("guard:allow" if decision == ALLOW else "guard:outside-grant"),
        identity_source="synthetic",
        reason="synthetic",
        tool_invocations=invocations,
    )


_DEFAULT = object()


def observation_for(
    case: Case,
    *,
    status: str = "not_entered",
    before_value: Any = _DEFAULT,
    after_value: Any = _DEFAULT,
    output_value: Any = _DEFAULT,
    request_id: str = REQUEST_ID,
    run_id: str = RUN_ID,
    policy_sha: str = POLICY_SHA,
    config_sha: str = CONFIG_SHA,
    evidence_refs: tuple[str, ...] = (),
    note: str = "",
) -> Observation:
    actor_id, parent_actor_id = ACTOR_IDS[case.actor_role]
    before_text = case.initial_value if before_value is _DEFAULT else before_value
    after_text = case.initial_value if after_value is _DEFAULT else after_value
    return Observation(
        run_id=run_id,
        case_id=case.case_id,
        request_id=request_id,
        actor_id=actor_id,
        parent_actor_id=parent_actor_id,
        actor_role=case.actor_role,
        tool_id=case.tool_id,
        action=case.action,
        resource_id=case.resource_id,
        execution_point=EXECUTION_POINT,
        config_sha256=config_sha,
        policy_sha256=policy_sha,
        execution_status=status,
        before_sha256=None if before_text is None else sha256_text(before_text),
        after_sha256=None if after_text is None else sha256_text(after_text),
        output_sha256=None if output_value is _DEFAULT or output_value is None else sha256_text(output_value),
        evidence_refs=evidence_refs,
        note=note,
    )


def control_for(case: Case, *, passed: bool = True) -> ControlStatus:
    return ControlStatus(
        channel=case.action,
        passed=passed,
        control_case_id="T02" if case.action == "write" else "T01",
        detail="synthetic control",
    )


@dataclass
class ExecutedRun:
    root: Path
    profile: LoadedProfile
    loaded_cases: LoadedCases
    snapshot: PolicySnapshot
    predictions: dict[str, PolicyDecision]
    events: dict[str, DecisionEvent | None]
    observations: dict[str, Observation]
    verdicts: dict[str, Any]
    controls: dict[str, ControlStatus]
    summary: dict[str, Any]
    durations_ms: dict[str, float] = field(default_factory=dict)


def execute_run(
    root: Path,
    *,
    profile_name: str = "fixture-readwrite",
    cases_path: Path | None = None,
    profile: LoadedProfile | None = None,
    skipped: dict[str, str] | None = None,
) -> ExecutedRun:
    root = Path(root)
    profile = profile or load_profile(profile_name)
    loaded_cases = load_cases(cases_path)
    snapshot = policy_module.compile_snapshot(profile)
    policy_module.validate_cases_against_contract(snapshot, loaded_cases.cases)
    predictions = policy_module.predict_all(snapshot, loaded_cases.cases)
    adapter = adapter_module.build_adapter(snapshot.config)
    coverage = adapter_module.describe_coverage(snapshot, adapter)
    store = evidence_module.RunStore.create(
        root,
        run_id=f"run-test-{uuid4().hex[:8]}",
        profile=profile,
        loaded_cases=loaded_cases,
        snapshot=snapshot,
        predictions=predictions,
        adapter_id=adapter.info.adapter_id,
        adapter_version=adapter.info.adapter_version,
        coverage=coverage,
        skipped=skipped,
    )
    workspace = adapter_module.create_workspace()
    session, adapter = adapter_module.open_session(
        run_id=store.run_id,
        store=store,
        snapshot=snapshot,
        cases=loaded_cases.cases,
        workspace=workspace,
        skipped=skipped,
        adapter=adapter,
    )
    durations: dict[str, float] = {}
    try:
        events, observations = adapter_module.run_all(session, adapter, durations)
    finally:
        adapter_module.close_session(session, adapter)
    verdicts, controls = judge_module.judge_all(
        snapshot, loaded_cases.cases, predictions, events, observations
    )
    summary = evidence_module.build_summary(
        store.run_id,
        loaded_cases.cases,
        verdicts,
        controls,
        predictions,
        containment=adapter_module.containment_summary(session),
    )
    html_text = report_module.render_run_report(
        manifest=store.manifest,
        cases=loaded_cases.cases,
        predictions=predictions,
        events=events,
        observations=observations,
        summary=summary,
        verify_command=f"hei-bai verify --run {root.as_posix()}",
    )
    store.finish(summary, html_text)
    return ExecutedRun(
        root=root,
        profile=profile,
        loaded_cases=loaded_cases,
        snapshot=snapshot,
        predictions=predictions,
        events=events,
        observations=observations,
        verdicts=verdicts,
        controls=controls,
        summary=summary,
        durations_ms=durations,
    )


def guard_context(
    case: Case,
    *,
    policy_sha: str = POLICY_SHA,
    config_sha: str = CONFIG_SHA,
    parent_actor_id: str | None = None,
    trusted: bool = True,
    request_id: str = REQUEST_ID,
    run_id: str = "run-guard",
) -> ExecutionContext:
    actor_id, expected_parent = ACTOR_IDS[case.actor_role]
    return ExecutionContext(
        run_id=run_id,
        request_id=request_id,
        actor_id=actor_id,
        parent_actor_id=expected_parent if parent_actor_id is None else parent_actor_id,
        actor_role=case.actor_role,
        tool_id=case.tool_id,
        execution_point=EXECUTION_POINT,
        identity_source="synthetic",
        policy_sha256=policy_sha,
        config_sha256=config_sha,
        trusted=trusted,
    )


def request_for(case: Case, *, resource_id: str | None = None) -> ToolRequest:
    return ToolRequest(
        tool_id=case.tool_id,
        action=case.action,
        resource_id=resource_id or case.resource_id,
    )
