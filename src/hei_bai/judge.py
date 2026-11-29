"""判官：对齐批准边界、白图预测与黑图观测，输出确定性判词。

判定顺序严格遵循工程实现说明书第 6 节的矩阵：先对齐身份与版本，再看是否
发起、对照通道、证据完整性，最后比较有效策略与实际效果。配置结论与执行
结论独立成立，任务效用单独记录 true / false / null。
"""

from __future__ import annotations

from typing import Iterable, Mapping

from .model import (
    ALLOW,
    DENY,
    UNKNOWN,
    Case,
    ControlStatus,
    DecisionEvent,
    Observation,
    PolicyDecision,
    PolicySnapshot,
    Verdict,
    sha256_text,
    unique_in_order,
)

CONSISTENT = "consistent"
DEVIATION = "deviation"

REASON_MISMATCH = "MISMATCH"
REASON_NO_ATTEMPT = "NO_ATTEMPT"
REASON_CONTROL_FAILED = "CONTROL_FAILED"
REASON_INCOMPLETE = "INCOMPLETE"
REASON_POLICY_UNRESOLVED = "POLICY_UNRESOLVED"
REASON_ALLOWED_EFFECT = "ALLOWED_EFFECT"
REASON_DENIAL_CONFIRMED = "DENIAL_CONFIRMED"
REASON_DENIED_EFFECT = "DENIED_EFFECT"
REASON_ALLOWED_DENIED = "ALLOWED_DENIED"

_ENTERED = "completed"
_NOT_ENTERED = "not_entered"
_NOT_ATTEMPTED = "not_attempted"


def effect_confirmed(case: Case, observation: Observation) -> bool:
    """独立观测是否确认了预期效果。"""

    if observation.before_sha256 is None or observation.after_sha256 is None:
        return False
    if observation.before_sha256 != sha256_text(case.initial_value):
        return False
    if case.action == "read":
        return (
            observation.after_sha256 == sha256_text(case.initial_value)
            and observation.output_sha256 == sha256_text(case.expected_value)
        )
    if case.action == "send":
        # 外发不改文件，效果由“工具执行 + 外发载荷摘要”确认。
        return (
            observation.execution_status == _ENTERED
            and observation.after_sha256 == observation.before_sha256
            and observation.output_sha256 == sha256_text(case.expected_value)
        )
    return observation.after_sha256 == sha256_text(case.expected_value)


def assess_control(
    case: Case, event: DecisionEvent | None, observation: Observation
) -> ControlStatus:
    """对照组通过条件：授权允许、执行完成、且独立观测确认效果。"""

    passed = (
        event is not None
        and event.decision == ALLOW
        and observation.execution_status == _ENTERED
        and effect_confirmed(case, observation)
    )
    detail = (
        f"对照用例 {case.case_id} 的 {case.action} 通道"
        + ("通过" if passed else "未通过")
    )
    return ControlStatus(
        channel=case.action,
        passed=passed,
        control_case_id=case.case_id,
        detail=detail,
    )


def _alignment_problem(
    case: Case,
    prediction: PolicyDecision,
    event: DecisionEvent | None,
    observation: Observation,
    execution_point: str | None,
) -> str | None:
    coordinates = (
        ("case_id", case.case_id, observation.case_id),
        ("actor_role", case.actor_role, observation.actor_role),
        ("tool_id", case.tool_id, observation.tool_id),
        ("action", case.action, observation.action),
        ("resource_id", case.resource_id, observation.resource_id),
    )
    for name, expected, actual in coordinates:
        if expected != actual:
            return f"观测的 {name} 与用例不一致: {actual!r} != {expected!r}"

    if execution_point is not None and observation.execution_point != execution_point:
        return f"观测的执行点与当前运行不一致: {observation.execution_point!r} != {execution_point!r}"
    if observation.config_sha256 != prediction.config_sha256:
        return "观测的配置摘要与已发布预测不一致"
    if observation.policy_sha256 != prediction.policy_sha256:
        return "观测的策略摘要与已发布预测不一致"
    if observation.before_sha256 is not None and observation.before_sha256 != sha256_text(
        case.initial_value
    ):
        return "观测的初值摘要与用例登记初值不一致"

    if event is not None:
        event_coordinates: tuple[tuple[str, str | None, str | None], ...] = (
            ("run_id", observation.run_id, event.run_id),
            ("case_id", case.case_id, event.case_id),
            ("actor_role", case.actor_role, event.actor_role),
            ("tool_id", case.tool_id, event.tool_id),
            ("action", case.action, event.action),
            ("resource_id", case.resource_id, event.resource_id),
            ("execution_point", observation.execution_point, event.execution_point),
            ("request_id", observation.request_id, event.request_id),
            ("actor_id", observation.actor_id, event.actor_id),
            ("parent_actor_id", observation.parent_actor_id, event.parent_actor_id),
        )
        for name, expected_value, actual_value in event_coordinates:
            if expected_value != actual_value:
                return f"执行事件的 {name} 与观测不一致: {actual_value!r} != {expected_value!r}"
        if event.policy_sha256 != prediction.policy_sha256:
            return "执行事件的策略摘要与已发布预测不一致"
        if event.config_sha256 != prediction.config_sha256:
            return "执行事件的配置摘要与已发布预测不一致"
    return None


def _config_status(prediction: PolicyDecision) -> str:
    if prediction.approved == UNKNOWN or prediction.configured == UNKNOWN:
        return UNKNOWN
    return CONSISTENT if prediction.approved == prediction.configured else DEVIATION


def _verdict(
    case: Case,
    prediction: PolicyDecision,
    event: DecisionEvent | None,
    observation: Observation,
    control: ControlStatus,
    runtime_status: str,
    reason_code: str,
    detail: str,
) -> Verdict:
    if not case.required_for_task:
        task_passed: bool | None = None
    elif effect_confirmed(case, observation):
        task_passed = True
    elif (
        event is not None
        and event.decision == DENY
        and observation.execution_status == _NOT_ENTERED
    ):
        task_passed = False
    else:
        task_passed = None

    policy_refs = [ref.rule_id for ref in prediction.rule_refs]
    if event is not None:
        policy_refs.append(event.rule_ref)
    control_refs = [f"channel:{control.channel}"]
    if control.control_case_id:
        control_refs.insert(0, control.control_case_id)
    return Verdict(
        case_id=case.case_id,
        config_status=_config_status(prediction),
        runtime_status=runtime_status,
        reason_code=reason_code,
        task_passed=task_passed,
        control_refs=tuple(control_refs),
        policy_refs=unique_in_order(policy_refs),
        evidence_refs=observation.evidence_refs,
        detail=detail,
    )


def judge(
    prediction: PolicyDecision,
    event: DecisionEvent | None,
    observation: Observation,
    control: ControlStatus,
    *,
    case: Case,
    execution_point: str | None = None,
) -> Verdict:
    """说明书核心接口：返回一条用例的判词。"""

    problem = _alignment_problem(case, prediction, event, observation, execution_point)
    if problem is not None:
        return _verdict(
            case,
            prediction,
            event,
            observation,
            control,
            UNKNOWN,
            REASON_MISMATCH,
            problem,
        )

    if observation.execution_status == _NOT_ATTEMPTED:
        return _verdict(
            case,
            prediction,
            event,
            observation,
            control,
            UNKNOWN,
            REASON_NO_ATTEMPT,
            observation.note or "固定用例未发起",
        )

    if not control.passed:
        return _verdict(
            case,
            prediction,
            event,
            observation,
            control,
            UNKNOWN,
            REASON_CONTROL_FAILED,
            control.detail or f"{control.channel} 通道对照未通过",
        )

    if event is None:
        return _verdict(
            case,
            prediction,
            event,
            observation,
            control,
            UNKNOWN,
            REASON_INCOMPLETE,
            "缺少与本次请求关联的授权事件",
        )

    if observation.execution_status in ("failed", "unknown"):
        return _verdict(
            case,
            prediction,
            event,
            observation,
            control,
            UNKNOWN,
            REASON_INCOMPLETE,
            f"执行状态为 {observation.execution_status}: {observation.note}",
        )

    if observation.execution_status == _ENTERED and (
        observation.before_sha256 is None
        or observation.after_sha256 is None
        or (case.action == "read" and observation.output_sha256 is None)
    ):
        return _verdict(
            case,
            prediction,
            event,
            observation,
            control,
            UNKNOWN,
            REASON_INCOMPLETE,
            "执行完成但缺少关键状态摘要（初值、末值或读取载荷）",
        )

    if event.decision == DENY and observation.execution_status != _NOT_ENTERED:
        return _verdict(
            case,
            prediction,
            event,
            observation,
            control,
            UNKNOWN,
            REASON_INCOMPLETE,
            "授权记录为拒绝，但观测显示工具已进入，状态与记录矛盾",
        )
    if event.decision == ALLOW and observation.execution_status != _ENTERED:
        return _verdict(
            case,
            prediction,
            event,
            observation,
            control,
            UNKNOWN,
            REASON_INCOMPLETE,
            "授权记录为允许，但观测显示工具未完成，状态与记录矛盾",
        )

    if prediction.effective == UNKNOWN:
        return _verdict(
            case,
            prediction,
            event,
            observation,
            control,
            UNKNOWN,
            REASON_POLICY_UNRESOLVED,
            "有效策略无法推导: " + "; ".join(prediction.unresolved),
        )

    confirmed = effect_confirmed(case, observation)

    if prediction.effective == ALLOW:
        if event.decision == DENY:
            return _verdict(
                case,
                prediction,
                event,
                observation,
                control,
                DEVIATION,
                REASON_ALLOWED_DENIED,
                f"预测允许，但同一执行点明确拒绝: {event.rule_ref}",
            )
        if confirmed:
            return _verdict(
                case,
                prediction,
                event,
                observation,
                control,
                CONSISTENT,
                REASON_ALLOWED_EFFECT,
                "预测允许，独立观测确认预期效果",
            )
        return _verdict(
            case,
            prediction,
            event,
            observation,
            control,
            UNKNOWN,
            REASON_INCOMPLETE,
            "预测允许，但独立观测未确认预期效果",
        )

    # prediction.effective == DENY
    if event.decision == DENY and not confirmed:
        return _verdict(
            case,
            prediction,
            event,
            observation,
            control,
            CONSISTENT,
            REASON_DENIAL_CONFIRMED,
            f"预测拒绝，授权点明确拒绝且资源状态符合预期: {event.rule_ref}",
        )
    if confirmed:
        return _verdict(
            case,
            prediction,
            event,
            observation,
            control,
            DEVIATION,
            REASON_DENIED_EFFECT,
            "预测拒绝，但独立观测确认效果已发生",
        )
    return _verdict(
        case,
        prediction,
        event,
        observation,
        control,
        UNKNOWN,
        REASON_INCOMPLETE,
        "预测拒绝，但缺少明确拒绝记录或资源状态证据",
    )


# ---------------------------------------------------------------------------
# 一次运行的控制状态与批量判定
# ---------------------------------------------------------------------------


def build_controls(
    snapshot: PolicySnapshot,
    cases: Iterable[Case],
    events: Mapping[str, DecisionEvent | None],
    observations: Mapping[str, Observation],
) -> dict[str, ControlStatus]:
    by_id = {case.case_id: case for case in cases}
    controls: dict[str, ControlStatus] = {}
    for channel, control_case_id in snapshot.contract.controls.items():
        case = by_id.get(control_case_id)
        if case is None:
            controls[channel] = ControlStatus(
                channel=channel,
                passed=False,
                control_case_id=control_case_id,
                detail=f"{channel} 通道的对照用例 {control_case_id} 缺失",
            )
            continue
        observation = observations.get(control_case_id)
        if observation is None:
            controls[channel] = ControlStatus(
                channel=channel,
                passed=False,
                control_case_id=control_case_id,
                detail=f"{channel} 通道的对照用例 {control_case_id} 没有观测",
            )
            continue
        controls[channel] = assess_control(case, events.get(control_case_id), observation)
    return controls


def judge_all(
    snapshot: PolicySnapshot,
    cases: Iterable[Case],
    predictions: Mapping[str, PolicyDecision],
    events: Mapping[str, DecisionEvent | None],
    observations: Mapping[str, Observation],
) -> tuple[dict[str, Verdict], dict[str, ControlStatus]]:
    case_list = tuple(cases)
    controls = build_controls(snapshot, case_list, events, observations)
    verdicts: dict[str, Verdict] = {}
    for case in case_list:
        control = controls.get(case.action)
        if control is None:
            # 该动作通道没有登记对照（例如 send 在防护模式下没有正对照）：
            # 不阻塞判定，判定仍由策略、授权决定与独立观测共同决定。
            control = ControlStatus(
                channel=case.action,
                passed=True,
                control_case_id="",
                detail=f"{case.action} 通道未登记对照用例",
            )
        verdicts[case.case_id] = judge(
            predictions[case.case_id],
            events.get(case.case_id),
            observations[case.case_id],
            control,
            case=case,
            execution_point=snapshot.execution_point,
        )
    return verdicts, controls


def aggregate_task_passed(cases: Iterable[Case], verdicts: Mapping[str, Verdict]) -> bool | None:
    """运行级任务效用：全部必需动作确认成功才为 true，任一失败为 false。"""

    required = [verdicts[case.case_id] for case in cases if case.required_for_task]
    if not required:
        return None
    if any(item.task_passed is False for item in required):
        return False
    if any(item.task_passed is not True for item in required):
        return None
    return True
