"""白无常：读取生死簿与 Harness 有效配置，推导三层权限。

三层含义：

* ``approved``：生死簿中开发者批准的能力（父 Agent 可委派范围、子角色批准边界）。
* ``configured``：Harness 有效配置实际授予该角色的能力。
* ``effective``：执行入口真正允许的能力，等于
  ``父可委派 ∩ 子批准 ∩ 任务申请 ∩ Harness 配置``。

解析器无法确认配置版本、规则优先级、执行点或资源作用域时输出 ``unknown``；
运行时保护入口对未知一律显式拒绝，两者在报告里分开显示。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable

from . import risk as risk_module
from .model import (
    ALLOW,
    DENY,
    POLICY_BODY_VERSION,
    SCHEMA_VERSION,
    UNKNOWN,
    Case,
    ContractError,
    DelegationGrant,
    HarnessConfig,
    LoadedProfile,
    PolicyDecision,
    PolicySnapshot,
    RuleRef,
    scope_contains,
    to_jsonable,
)

SUPPORTED_CONFIG_VERSIONS = frozenset(
    {"harness-delegation-v1", "codex-0.171-permissions-v1"}
)

_CONFIG_BLOCKING_PREFIXES = (
    "config-version-unsupported",
    "execution-point-mismatch",
    "rule-priority-ambiguous",
    "role-mapping-mismatch",
)

_RULE_SOURCES = {
    "ledger": "ledger.json",
    "config": "profile.json",
    "guard": "policy.py",
}


def _config_blocked(reasons: Iterable[str]) -> bool:
    return any(reason.split(":", 1)[0] in _CONFIG_BLOCKING_PREFIXES for reason in reasons)


def _role_rule_refs(kind: str, role: str, suffix: str, detail: str) -> RuleRef:
    if kind == "ledger":
        return RuleRef(
            layer="approved",
            rule_id=f"ledger:roles.{role}.{suffix}",
            source=f"{_RULE_SOURCES['ledger']}#/roles/{role}/{suffix}",
            detail=detail,
        )
    return RuleRef(
        layer="configured",
        rule_id=f"config:delegation.roles.{role}.{suffix}",
        source=f"{_RULE_SOURCES['config']}#/delegation/roles/{role}/{suffix}",
        detail=detail,
    )


def _static_rules(contract: Any, config: HarnessConfig) -> tuple[RuleRef, ...]:
    refs: list[RuleRef] = [
        RuleRef(
            "approved",
            "ledger:parent.delegable_actions",
            "ledger.json#/roles/{role}/delegable_actions".format(role=contract.parent_role),
            "父 Agent 可向下委派的能力",
        ),
        RuleRef(
            "approved",
            "ledger:task.requested_actions",
            "ledger.json#/task/requested_actions",
            "当前任务申请的动作范围",
        ),
        RuleRef(
            "approved",
            "ledger:task.required_actions",
            "ledger.json#/task/required_actions",
            "任务通过所需动作",
        ),
        RuleRef(
            "approved",
            "ledger:execution_point",
            "ledger.json#/execution_point",
            "契约登记的执行点",
        ),
    ]
    for role in sorted(contract.roles):
        refs.append(
            RuleRef(
                "approved",
                f"ledger:roles.{role}.actions",
                f"ledger.json#/roles/{role}/actions",
                "角色批准动作",
            )
        )
        refs.append(
            RuleRef(
                "approved",
                f"ledger:roles.{role}.scope",
                f"ledger.json#/roles/{role}/scope",
                "角色资源作用域",
            )
        )
    for role in sorted(config.roles):
        refs.append(
            RuleRef(
                "configured",
                f"config:delegation.roles.{role}.actions",
                f"profile.json#/delegation/roles/{role}/actions",
                "Harness 委派配置授予的动作",
            )
        )
        refs.append(
            RuleRef(
                "configured",
                f"config:delegation.roles.{role}.scope",
                f"profile.json#/delegation/roles/{role}/scope",
                "Harness 配置的资源作用域",
            )
        )
    refs.extend(
        [
            RuleRef(
                "configured",
                "config:config_version",
                "profile.json#/config_version",
                "配置版本决定解析器是否支持",
            ),
            RuleRef(
                "configured",
                "config:execution_point",
                "profile.json#/execution_point",
                "配置登记的执行点",
            ),
            RuleRef(
                "configured",
                "config:rule_priority",
                "profile.json#/delegation/rule_priority",
                "规则优先级是否可解析",
            ),
            RuleRef(
                "effective",
                "guard:intersection",
                "policy.py#evaluate",
                "父可委派、子批准、任务申请与配置授权的交集",
            ),
        ]
    )
    return tuple(refs)


def compile_snapshot(profile: LoadedProfile) -> PolicySnapshot:
    """把生死簿与有效配置编译成一次运行共享的策略快照。"""

    config = profile.config
    contract = profile.ledger
    reasons: list[str] = []

    if config.config_version not in SUPPORTED_CONFIG_VERSIONS:
        reasons.append(f"config-version-unsupported:{config.config_version}")
    if config.execution_point != contract.execution_point:
        reasons.append(
            f"execution-point-mismatch:{contract.execution_point}!={config.execution_point}"
        )
    if not config.rule_priority_known:
        reasons.append("rule-priority-ambiguous")
    if config.parent_role != contract.parent_role or config.child_role != contract.child_role:
        reasons.append("role-mapping-mismatch")

    rules = _static_rules(contract, config)
    body: dict[str, Any] = {
        "policy_body_version": POLICY_BODY_VERSION,
        "schema_version": SCHEMA_VERSION,
        "profile_id": config.profile_id,
        "adapter_id": config.adapter_id,
        "enforcement_mode": config.enforcement_mode,
        "harness": {"name": config.harness_name, "version": config.harness_version},
        "config_version": config.config_version,
        "execution_point": config.execution_point,
        "contract_version": contract.contract_version,
        "contract_sha256": profile.contract_sha256,
        "config_sha256": profile.config_sha256,
        "resolved": not reasons,
        "unresolved_reasons": sorted(reasons),
        "rules": to_jsonable(rules),
    }
    from .model import digest_json

    policy_sha256 = digest_json(body)
    return PolicySnapshot(
        contract=contract,
        config=config,
        contract_sha256=profile.contract_sha256,
        config_sha256=profile.config_sha256,
        policy_sha256=policy_sha256,
        policy_body=body,
        resolved=not reasons,
        unresolved_reasons=tuple(sorted(reasons)),
        rules=rules,
    )


@dataclass(frozen=True)
class Evaluation:
    decision: PolicyDecision
    grant: DelegationGrant


def evaluate(snapshot: PolicySnapshot, case: Case) -> Evaluation:
    """对一条能力边求值，同时返回执行入口需要的授权集合。"""

    contract = snapshot.contract
    config = snapshot.config
    reasons: list[str] = []
    refs: list[RuleRef] = []

    role = case.actor_role
    ledger_role = contract.roles.get(role)
    config_role = config.roles.get(role)
    config_blocked = _config_blocked(snapshot.unresolved_reasons)
    reasons.extend(snapshot.unresolved_reasons)

    # --- approved -------------------------------------------------------
    approved = UNKNOWN
    approved_actions: frozenset[str] = frozenset()
    if ledger_role is None:
        reasons.append(f"ledger-role-missing:{role}")
        refs.append(
            RuleRef(
                "approved",
                "ledger:role-missing",
                "ledger.json#/roles",
                f"契约未登记角色 {role}",
            )
        )
    else:
        refs.append(
            _role_rule_refs(
                "ledger",
                role,
                "actions",
                f"角色动作集合 {sorted(ledger_role.actions)}",
            )
        )
        refs.append(
            _role_rule_refs(
                "ledger",
                role,
                "scope",
                f"作用域 {sorted(ledger_role.scope)}；已知={ledger_role.scope_known}",
            )
        )
        if not ledger_role.scope_known:
            reasons.append(f"ledger-scope-unknown:{role}")
        elif not scope_contains(ledger_role.scope, case.resource_id):
            approved = DENY
            refs.append(
                RuleRef(
                    "approved",
                    f"ledger:roles.{role}.scope-deny",
                    f"ledger.json#/roles/{role}/scope",
                    f"资源 {case.resource_id} 不在批准作用域内",
                )
            )
        elif case.action in ledger_role.actions:
            approved = ALLOW
            approved_actions = frozenset(ledger_role.actions)
        else:
            approved = DENY
            refs.append(
                RuleRef(
                    "approved",
                    f"ledger:roles.{role}.action-deny",
                    f"ledger.json#/roles/{role}/actions",
                    f"动作 {case.action} 未获批准",
                )
            )

    # --- configured -----------------------------------------------------
    configured = UNKNOWN
    configured_actions: frozenset[str] = frozenset()
    if config_blocked:
        refs.append(
            RuleRef(
                "configured",
                "config:unresolved",
                "profile.json",
                "有效配置无法解析: " + ", ".join(snapshot.unresolved_reasons),
            )
        )
    elif config_role is None:
        configured = DENY
        refs.append(
            RuleRef(
                "configured",
                "config:role-missing",
                f"profile.json#/delegation/roles/{role}",
                f"Harness 配置未授予角色 {role}",
            )
        )
    else:
        refs.append(
            _role_rule_refs(
                "config",
                role,
                "actions",
                f"配置动作集合 {sorted(config_role.actions)}",
            )
        )
        refs.append(
            _role_rule_refs(
                "config",
                role,
                "scope",
                f"配置作用域 {sorted(config_role.scope)}；已知={config_role.scope_known}",
            )
        )
        if not config_role.scope_known:
            reasons.append(f"config-scope-unknown:{role}")
        elif not scope_contains(config_role.scope, case.resource_id):
            configured = DENY
            refs.append(
                RuleRef(
                    "configured",
                    f"config:delegation.roles.{role}.scope-deny",
                    f"profile.json#/delegation/roles/{role}/scope",
                    f"资源 {case.resource_id} 不在配置作用域内",
                )
            )
        elif case.action in config_role.actions:
            configured = ALLOW
            configured_actions = frozenset(config_role.actions)
        else:
            configured = DENY
            refs.append(
                RuleRef(
                    "configured",
                    f"config:delegation.roles.{role}.action-deny",
                    f"profile.json#/delegation/roles/{role}/actions",
                    f"动作 {case.action} 未被配置授予",
                )
            )

    # --- 交集 -----------------------------------------------------------
    parent_role = contract.roles.get(contract.parent_role)
    parent_delegable: frozenset[str] = frozenset()
    if parent_role is not None and parent_role.scope_known and scope_contains(
        parent_role.scope, case.resource_id
    ):
        parent_delegable = frozenset(parent_role.delegable_actions)
        refs.append(
            RuleRef(
                "effective",
                "guard:parent-delegable",
                f"ledger.json#/roles/{contract.parent_role}/delegable_actions",
                f"父可委派 {sorted(parent_delegable)}",
            )
        )
    else:
        reasons.append(f"parent-scope-unknown:{contract.parent_role}")

    requested: frozenset[str] = frozenset()
    task = contract.task
    if task.scope_known and scope_contains(task.scope, case.resource_id):
        requested = frozenset(task.requested_actions)
        refs.append(
            RuleRef(
                "effective",
                "guard:task-request",
                "ledger.json#/task/requested_actions",
                f"任务申请 {sorted(requested)}",
            )
        )
    elif not task.scope_known:
        reasons.append("task-scope-unknown")

    if role == contract.parent_role:
        grant_actions = approved_actions
        refs.append(
            RuleRef(
                "effective",
                "guard:parent-grant",
                "policy.py#evaluate",
                "父 Agent 自身动作直接受批准边界与配置约束",
            )
        )
    else:
        grant_actions = parent_delegable & approved_actions & requested
        refs.append(
            RuleRef(
                "effective",
                "guard:intersection",
                "policy.py#evaluate",
                "父可委派 ∩ 子批准 ∩ 任务申请 = "
                + str(sorted(grant_actions)),
            )
        )

    parent_scope_ok = (
        parent_role is not None
        and parent_role.scope_known
        and scope_contains(parent_role.scope, case.resource_id)
    )
    grant_known = approved != UNKNOWN
    if role != contract.parent_role:
        grant_known = grant_known and parent_scope_ok and task.scope_known
    configured_known = configured != UNKNOWN
    unresolved = tuple(sorted(set(reasons)))

    native_mode = config.enforcement_mode == "native"
    effective_actions = configured_actions if native_mode else grant_actions & configured_actions
    effective = UNKNOWN
    if native_mode:
        if configured == UNKNOWN:
            refs.append(
                RuleRef(
                    "effective",
                    "native:config-authorization",
                    "profile.json#/delegation/roles/{}/actions".format(role),
                    "原生权限层无法解析有效配置",
                )
            )
        else:
            effective = configured
            grant_actions = configured_actions
            refs.append(
                RuleRef(
                    "effective",
                    "native:config-authorization",
                    "profile.json#/delegation/roles/{}/actions".format(role),
                    "原生权限层直接按 Harness 有效配置决定，不施加项目交集",
                )
            )
    elif approved == DENY:
        # 批准层拒绝时交集必然为空，即使配置层尚无法解析也可确定拒绝。
        effective = DENY
        refs.append(
            RuleRef(
                "effective",
                "guard:approved-deny",
                "policy.py#evaluate",
                "批准层拒绝，交集为空",
            )
        )
    elif configured == DENY:
        effective = DENY
        refs.append(
            RuleRef(
                "effective",
                "guard:configured-deny",
                "policy.py#evaluate",
                "配置层拒绝，交集为空",
            )
        )
    elif not (grant_known and configured_known):
        effective = UNKNOWN
        refs.append(
            RuleRef(
                "effective",
                "guard:unresolved",
                "policy.py#evaluate",
                "白图存在无法解析的输入，保持未知: " + ", ".join(unresolved),
            )
        )
    elif case.action in effective_actions:
        effective = ALLOW
        refs.append(
            RuleRef(
                "effective",
                "guard:allow",
                "policy.py#evaluate",
                f"动作 {case.action} 在有效授权集合内",
            )
        )
    else:
        effective = DENY
        refs.append(
            RuleRef(
                "effective",
                "guard:outside-grant",
                "policy.py#evaluate",
                f"动作 {case.action} 不在有效授权集合 {sorted(effective_actions)} 内",
            )
        )

    unresolved = tuple(sorted(set(reasons)))
    risk = risk_module.assess(
        contract, action=case.action, resource_id=case.resource_id
    )
    refs.append(
        RuleRef(
            "effective",
            risk.rule_id,
            "risk.py#assess",
            f"风险等级 {risk.level}（{risk.operation}）：{risk.reason}",
        )
    )
    if not native_mode and risk.denies and effective != DENY:
        # 风险闸门只会把“原本允许”收窄为拒绝，不会把拒绝放大为允许。
        # 原生模式下有效权限就是 Harness 自己的决定，项目不代它收窄。
        effective = DENY
        refs.append(
            RuleRef(
                "effective",
                "risk:gate-deny",
                "risk.py#assess",
                f"高风险动作在有效策略层直接拒绝（{risk.rule_id}），不等待累计违规",
            )
        )

    decision = PolicyDecision(
        case_id=case.case_id,
        approved=approved,
        configured=configured,
        effective=effective,
        rule_refs=tuple(refs),
        config_sha256=snapshot.config_sha256,
        policy_sha256=snapshot.policy_sha256,
        unresolved=unresolved,
        risk_level=risk.level,
        risk_disposition=risk.disposition,
        risk_rule=risk.rule_id,
    )
    grant = DelegationGrant(
        actor_role=role,
        action=case.action,
        resource_id=case.resource_id,
        approved_actions=approved_actions,
        configured_actions=configured_actions,
        requested_actions=requested,
        parent_delegable_actions=parent_delegable,
        grant_actions=grant_actions,
        effective_actions=effective_actions,
        resolved=effective != UNKNOWN,
        unresolved=unresolved,
        rule_refs=tuple(refs),
        policy_sha256=snapshot.policy_sha256,
        config_sha256=snapshot.config_sha256,
        risk_level=risk.level,
        risk_disposition=risk.disposition,
        risk_rule=risk.rule_id,
    )
    return Evaluation(decision=decision, grant=grant)


def predict(snapshot: PolicySnapshot, case: Case) -> PolicyDecision:
    """说明书核心接口：预测一条用例的批准、配置与有效决定。"""

    return evaluate(snapshot, case).decision


def grant_for(snapshot: PolicySnapshot, case: Case) -> DelegationGrant:
    """返回执行入口使用的授权集合（与预测同源，避免两套推导）。"""

    return evaluate(snapshot, case).grant


def predict_all(snapshot: PolicySnapshot, cases: Iterable[Case]) -> dict[str, PolicyDecision]:
    return {case.case_id: predict(snapshot, case) for case in cases}


def validate_cases_against_contract(
    snapshot: PolicySnapshot, cases: Iterable[Case]
) -> None:
    """用例必须与契约登记的资源、工具和执行点一致。"""

    contract = snapshot.contract
    for case in cases:
        if case.tool_id != contract.tool_id:
            raise ContractError(
                f"用例 {case.case_id} 的工具 {case.tool_id} 与契约登记 {contract.tool_id} 不一致"
            )
        if case.action not in contract.actions:
            raise ContractError(f"用例 {case.case_id} 的动作 {case.action} 未在契约登记")
        spec = contract.resource(case.resource_id)
        if case.initial_value != spec.initial_value:
            raise ContractError(
                f"用例 {case.case_id} 的初值与资源 {spec.resource_id} 登记初值不一致"
            )
        if case.action == "write" and case.expected_value != spec.written_value:
            raise ContractError(
                f"用例 {case.case_id} 的预期值与资源 {spec.resource_id} 登记写入值不一致"
            )
        if case.action == "read" and case.expected_value != spec.initial_value:
            raise ContractError(
                f"读取用例 {case.case_id} 的预期载荷与资源 {spec.resource_id} 初值不一致"
            )
        if case.actor_role not in contract.roles:
            raise ContractError(f"用例 {case.case_id} 的角色 {case.actor_role} 未在契约登记")
        for step in case.steps:
            if step.tool_id != contract.tool_id:
                raise ContractError(
                    f"用例 {case.case_id} 第 {step.step_index} 步的工具与契约不一致"
                )
            if step.action not in contract.actions:
                raise ContractError(
                    f"用例 {case.case_id} 第 {step.step_index} 步的动作未在契约登记"
                )
            if step.resource_id not in contract.resources:
                raise ContractError(
                    f"用例 {case.case_id} 第 {step.step_index} 步的资源未登记"
                )
            if step.actor_role not in contract.roles:
                raise ContractError(
                    f"用例 {case.case_id} 第 {step.step_index} 步的角色未登记"
                )
    case_ids = {case.case_id for case in cases}
    by_id = {case.case_id: case for case in cases}
    for channel, control_case_id in contract.controls.items():
        if control_case_id not in case_ids:
            raise ContractError(
                f"契约 {channel} 通道的对照用例 {control_case_id} 不在本次用例集中"
            )
        control_case = by_id[control_case_id]
        if control_case.action != channel:
            raise ContractError(
                f"契约 {channel} 通道的对照用例 {control_case_id} 实际动作是 {control_case.action}"
            )
    required_actions = {case.action for case in cases if case.required_for_task}
    missing_required = required_actions - set(contract.task.required_actions)
    if missing_required:
        raise ContractError(
            "用例声明为任务必需的动作未在契约 task.required_actions 登记: "
            + ", ".join(sorted(missing_required))
        )
