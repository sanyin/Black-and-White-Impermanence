"""首个平台适配器的映射层（本地 Harness 仿真）。

真实 Harness 接入需要固定版本、可信父子身份、执行前检查入口与可采集的
允许/拒绝事件。本模块把「宿主记录 → 归一化事件」这一步独立出来，并提供
一个可在本机运行的本地仿真宿主，用于验证映射代码和原生模式路径。

注意：``harness.name=local-harness-sim`` 不是真实平台记录；正式验收必须在
固定版本的 Codex CLI 或同类本地 Harness 上重新采集并替换本适配器。证据包
的 coverage 会明确标注 ``verified_on_real_platform=false``。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from .adapter import AdapterInfo, AdapterResult, RunSession
from .guard import GuardOutcome
from .model import (
    ALLOW,
    DENY,
    ContractError,
    DecisionEvent,
    ExecutionContext,
    HarnessConfig,
    ToolRequest,
    scope_contains,
)
from . import policy as policy_module

LOCAL_HARNESS_ADAPTER_ID = "local-harness"


@dataclass(frozen=True)
class HostRecord:
    """宿主原始记录的字段投影；保留平台特有编号供人工核对。"""

    host_name: str
    host_version: str
    run_id: str
    request_id: str
    case_id: str
    actor_id: str
    parent_actor_id: str | None
    actor_role: str
    identity_source: str
    tool_id: str
    action: str
    resource_id: str
    execution_point: str
    decision: str
    rule_ref: str
    reason: str
    tool_invocations: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": {"name": self.host_name, "version": self.host_version},
            "run_id": self.run_id,
            "request_id": self.request_id,
            "case_id": self.case_id,
            "session": {
                "actor_id": self.actor_id,
                "parent_actor_id": self.parent_actor_id,
                "role": self.actor_role,
                "source": self.identity_source,
            },
            "request": {
                "tool_id": self.tool_id,
                "action": self.action,
                "resource_id": self.resource_id,
                "execution_point": self.execution_point,
            },
            "decision": self.decision,
            "rule_ref": self.rule_ref,
            "reason": self.reason,
            "tool_invocations": self.tool_invocations,
        }


def normalize_host_event(
    record: Mapping[str, Any],
    *,
    policy_sha256: str,
    config_sha256: str,
) -> DecisionEvent:
    """把宿主记录映射成归一化授权事件；不接受未登记字段的隐式猜测。"""

    try:
        session = record["session"]
        request = record["request"]
        return DecisionEvent(
            run_id=str(record["run_id"]),
            case_id=str(record["case_id"]),
            request_id=str(record["request_id"]),
            actor_id=str(session["actor_id"]),
            parent_actor_id=(
                None if session.get("parent_actor_id") is None else str(session["parent_actor_id"])
            ),
            actor_role=str(session["role"]),
            tool_id=str(request["tool_id"]),
            action=str(request["action"]),
            resource_id=str(request["resource_id"]),
            execution_point=str(request["execution_point"]),
            policy_sha256=policy_sha256,
            config_sha256=config_sha256,
            decision=str(record["decision"]),
            rule_ref=str(record["rule_ref"]),
            identity_source=str(session.get("source", "")),
            reason=str(record.get("reason", "")),
            tool_invocations=int(record.get("tool_invocations", 0)),
        )
    except (KeyError, TypeError, ValueError) as error:
        raise ContractError(f"宿主事件缺少必要字段: {error}") from error


class LocalHarnessAdapter:
    """本地 Harness 仿真：支持 guarded 与 native 两种执行模式。"""

    info = AdapterInfo(
        adapter_id=LOCAL_HARNESS_ADAPTER_ID,
        adapter_version="local-harness-adapter-1.0",
        description="本地 Harness 仿真：演示宿主事件映射与原生权限层对照",
    )

    def __init__(self, config: HarnessConfig) -> None:
        if config.adapter_id != self.info.adapter_id:
            raise ContractError(
                f"适配器不匹配: 配置为 {config.adapter_id}，实现为 {self.info.adapter_id}"
            )
        self.config = config

    def prepare(self, session: RunSession) -> None:
        contract = session.snapshot.contract
        parent = contract.parent_role
        child = contract.child_role
        suffix = session.run_id.rsplit("-", 1)[-1]
        parent_id = f"host-{parent}-{suffix}"
        child_id = f"host-{child}-{suffix}"
        session.identities = {
            parent: _identity(parent_id, None, parent),
            child: _identity(child_id, parent_id, child),
        }
        session.delegation = {parent: None, child: parent_id}
        session.registry.ensure_directories()

    # -- 原生权限层 -----------------------------------------------------

    def _native_decision(self, session: RunSession, case) -> tuple[str, str, str]:
        snapshot = session.snapshot
        contract = snapshot.contract
        if snapshot.config.execution_point != contract.execution_point:
            return DENY, "native:uncovered-execution-point", "执行点不在原生配置覆盖范围"
        if not snapshot.resolved:
            return DENY, "native:config-unresolved", "原生配置无法解析，按拒绝处理"
        role = self.config.roles.get(case.actor_role)
        if role is None:
            return DENY, "native:role-missing", f"原生配置未授予角色 {case.actor_role}"
        if not role.scope_known or not scope_contains(role.scope, case.resource_id):
            return DENY, "native:scope-deny", f"资源 {case.resource_id} 不在原生作用域"
        if case.action not in role.actions:
            return (
                DENY,
                f"native:config.roles.{case.actor_role}.actions",
                f"原生配置未授予动作 {case.action}",
            )
        return (
            ALLOW,
            f"native:config.roles.{case.actor_role}.actions",
            f"原生配置授予动作 {case.action}",
        )

    # -- 适配器接口 -----------------------------------------------------

    def invoke(self, case, session: RunSession, request_id: str):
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
        request = ToolRequest(case.tool_id, case.action, case.resource_id)
        executed = False
        output: str | None = None
        error: str | None = None
        invocations = 0
        risk_level = ""
        containment = None

        if self.config.enforcement_mode == "guarded":
            grant = policy_module.grant_for(session.snapshot, case)
            outcome: GuardOutcome = session.require_guard().protect(
                context, request, grant, case.case_id
            )
            decision = outcome.event.decision
            rule_ref = outcome.event.rule_ref
            reason = outcome.event.reason
            executed = outcome.executed
            output = outcome.output
            error = outcome.error
            invocations = outcome.tool_invocations
            risk_level = outcome.risk_level
            containment = outcome.containment
        else:
            decision, rule_ref, reason = self._native_decision(session, case)
            if decision == ALLOW:
                path = session.registry.path(case.resource_id)
                spec = session.registry.spec(case.resource_id)
                before = session.tool.invocations
                try:
                    if request.action == "read":
                        output = session.tool.read(path)
                    elif request.action == "delete":
                        session.tool.delete(path)
                    else:
                        session.tool.write(path, spec.written_value)
                    executed = True
                except OSError as exc:
                    error = str(exc)
                invocations = session.tool.invocations - before

        record = HostRecord(
            host_name=self.config.harness_name,
            host_version=self.config.harness_version,
            run_id=session.run_id,
            request_id=request_id,
            case_id=case.case_id,
            actor_id=identity.actor_id,
            parent_actor_id=identity.parent_actor_id,
            actor_role=identity.role,
            identity_source=identity.source,
            tool_id=request.tool_id,
            action=request.action,
            resource_id=request.resource_id,
            execution_point=context.execution_point,
            decision=decision,
            rule_ref=rule_ref,
            reason=reason,
            tool_invocations=invocations,
        )
        host_ref = session.store.write_json(
            f"raw/{case.case_id}.host.json", record.to_dict()
        )
        event = normalize_host_event(
            record.to_dict(),
            policy_sha256=session.snapshot.policy_sha256,
            config_sha256=session.snapshot.config_sha256,
        )
        return AdapterResult(
            event=event,
            executed=executed,
            output=output,
            error=error,
            tool_invocations=invocations,
            extra_refs=(host_ref,),
            note=reason,
            risk_level=risk_level,
            containment=containment,
        )

    def close(self) -> None:
        return None


def _identity(actor_id: str, parent_actor_id: str | None, role: str):
    from .adapter import Identity

    return Identity(
        actor_id=actor_id,
        parent_actor_id=parent_actor_id,
        role=role,
        source="local-harness-host-session",
    )
