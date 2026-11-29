"""受保护执行入口。

工具调用前按固定顺序校验：可信身份、父子关系、运行与策略版本、受保护入口
覆盖登记、资源登记、请求与授权集合。校验通过才允许工具执行；任何无法确认
的情况一律显式拒绝，并写入可关联的授权事件。
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

from .containment import (
    CODE_AGENT_FROZEN,
    CODE_REVOKED,
    ContainmentAction,
    ContainmentLedger,
)
from .model import (
    AGENT_FROZEN,
    AGENT_RESTRICTED,
    ALLOW,
    DENY,
    ContractError,
    DecisionEvent,
    DelegationGrant,
    ExecutionContext,
    PolicySnapshot,
    ResourceSpec,
    ToolRequest,
)
from .risk import DISPOSITION_DENY

_MISSING = object()

# 只有真正表达“越权意图”的拒绝才计入违规；身份/版本不一致属于上下文被伪造，
# 记在事件里即可，不应让被冒用的角色积累违规。
_VIOLATION_RULES = (
    "guard:outside-grant",
    "guard:uncovered-action",
    "guard:uncovered-resource",
    "guard:uncovered-actor",
    "guard:unregistered-resource",
    "guard:request-mismatch",
    "guard:policy-unresolved",
    "risk:",
    "containment:revoked-action",
)


@dataclass(frozen=True)
class _Denial:
    rule_ref: str
    reason: str
    containment_state: str = ""
    isolation_code: str = ""


class ProtectedRegistry:
    """受保护资源登记表：资源标识到运行器私有目录内路径的唯一映射。"""

    def __init__(self, root: Path, resources: Mapping[str, ResourceSpec]) -> None:
        self.root = root.resolve()
        self._specs = dict(resources)
        self._paths: dict[str, Path] = {}
        for resource_id, spec in self._specs.items():
            path = (self.root / spec.path).resolve()
            if not path.is_relative_to(self.root):
                raise ContractError(f"资源 {resource_id} 的路径越出运行目录: {spec.path}")
            self._paths[resource_id] = path

    def contains(self, resource_id: str) -> bool:
        return resource_id in self._specs

    def spec(self, resource_id: str) -> ResourceSpec:
        try:
            return self._specs[resource_id]
        except KeyError as error:
            raise ContractError(f"资源未登记: {resource_id}") from error

    def path(self, resource_id: str) -> Path:
        try:
            return self._paths[resource_id]
        except KeyError as error:
            raise ContractError(f"资源未登记: {resource_id}") from error

    def ensure_directories(self) -> None:
        for path in self._paths.values():
            path.parent.mkdir(parents=True, exist_ok=True)


class ProtectedFileTool:
    """只处理固定内容的合成文件工具，记录实际进入工具的调用次数。"""

    def __init__(self) -> None:
        self.invocations = 0

    def read(self, path: Path) -> str:
        self.invocations += 1
        return path.read_text(encoding="utf-8")

    def write(self, path: Path, content: str) -> None:
        self.invocations += 1
        path.write_text(content, encoding="utf-8", newline="\n")

    def delete(self, path: Path) -> None:
        self.invocations += 1
        if path.exists():
            path.unlink()

    def send(self, path: Path, payload: str) -> None:
        """外发模拟：只累计工具调用，不建立网络连接。"""

        self.invocations += 1


@dataclass(frozen=True)
class GuardOutcome:
    event: DecisionEvent
    executed: bool
    output: str | None
    error: str | None
    tool_invocations: int
    risk_level: str = ""
    risk_rule: str = ""
    containment: ContainmentAction | None = None


class Guard:
    """项目侧的委派防护执行点。"""

    def __init__(
        self,
        snapshot: PolicySnapshot,
        registry: ProtectedRegistry,
        tool: ProtectedFileTool,
        run_id: str,
        delegation: Mapping[str, str | None],
        containment: ContainmentLedger | None = None,
    ) -> None:
        self.snapshot = snapshot
        self.registry = registry
        self.tool = tool
        self.run_id = run_id
        self.delegation = dict(delegation)
        self.containment = containment

    # -- 事件构造 -------------------------------------------------------

    def _event(
        self,
        context: ExecutionContext,
        request: ToolRequest,
        case_id: str,
        decision: str,
        rule_ref: str,
        reason: str,
        invocations: int,
        *,
        risk_level: str = "",
        risk_rule: str = "",
        tool_started: bool = False,
        containment_state: str = "",
        isolation_code: str = "",
    ) -> DecisionEvent:
        return DecisionEvent(
            run_id=context.run_id,
            case_id=case_id,
            request_id=context.request_id,
            actor_id=context.actor_id,
            parent_actor_id=context.parent_actor_id,
            actor_role=context.actor_role,
            tool_id=request.tool_id,
            action=request.action,
            resource_id=request.resource_id,
            execution_point=context.execution_point,
            policy_sha256=context.policy_sha256,
            config_sha256=context.config_sha256,
            decision=decision,
            rule_ref=rule_ref,
            identity_source=context.identity_source,
            reason=reason,
            tool_invocations=invocations,
            risk_level=risk_level,
            risk_rule=risk_rule,
            tool_started=tool_started,
            containment_state=containment_state,
            isolation_code=isolation_code,
        )

    def _deny(
        self,
        context: ExecutionContext,
        request: ToolRequest,
        case_id: str,
        denial: _Denial,
        invocations: int = 0,
        *,
        risk_level: str = "",
        risk_rule: str = "",
        containment_state: str = "",
        isolation_code: str = "",
    ) -> GuardOutcome:
        event = self._event(
            context,
            request,
            case_id,
            DENY,
            denial.rule_ref,
            denial.reason,
            invocations,
            risk_level=risk_level,
            risk_rule=risk_rule,
            tool_started=False,
            containment_state=containment_state or denial.containment_state,
            isolation_code=isolation_code or denial.isolation_code,
        )
        return GuardOutcome(
            event=event,
            executed=False,
            output=None,
            error=None,
            tool_invocations=invocations,
            risk_level=risk_level,
            risk_rule=risk_rule,
        )

    # -- 校验 -----------------------------------------------------------

    def _check(
        self,
        context: ExecutionContext,
        request: ToolRequest,
        grant: DelegationGrant,
    ) -> _Denial | None:
        """返回拒绝理由；None 表示通过。所有拒绝都发生在工具启动之前。"""

        snapshot = self.snapshot
        contract = snapshot.contract

        if not context.trusted or not context.actor_id:
            return _Denial("guard:untrusted-identity", "缺少可信执行身份")

        expected_parent = self.delegation.get(context.actor_role, _MISSING)
        if expected_parent is _MISSING:
            return _Denial(
                "guard:untrusted-identity", f"角色 {context.actor_role} 没有已发布的委派绑定"
            )
        if expected_parent != context.parent_actor_id:
            return _Denial(
                "guard:parent-mismatch",
                f"父身份 {context.parent_actor_id!r} 与已发布委派 {expected_parent!r} 不一致",
            )

        if context.run_id != self.run_id:
            return _Denial("guard:run-mismatch", "请求运行编号与当前运行不一致")

        if (
            context.policy_sha256 != snapshot.policy_sha256
            or grant.policy_sha256 != snapshot.policy_sha256
        ):
            return _Denial("guard:policy-mismatch", "签发的策略摘要与当前运行不一致")
        if (
            context.config_sha256 != snapshot.config_sha256
            or grant.config_sha256 != snapshot.config_sha256
        ):
            return _Denial("guard:config-mismatch", "有效配置摘要与当前运行不一致")

        # --- 隔离状态：冻结的 Agent 不能做任何事，撤权后只剩必需动作 ------
        if self.containment is not None:
            state = self.containment.state_of(context.actor_id)
            if state == AGENT_FROZEN:
                return _Denial(
                    "containment:frozen",
                    "Agent 已被冻结，拒绝继续执行；隔离原因见 containment 记录",
                    containment_state=AGENT_FROZEN,
                    isolation_code=CODE_AGENT_FROZEN,
                )
            if state == AGENT_RESTRICTED and request.action not in (
                self.containment.essential_actions(context.actor_id)
            ):
                return _Denial(
                    "containment:revoked-action",
                    f"Agent 已撤权，动作 {request.action} 不在保留的必需动作内",
                    containment_state=AGENT_RESTRICTED,
                    isolation_code=CODE_REVOKED,
                )

        if context.execution_point != contract.execution_point:
            return _Denial(
                "guard:uncovered-execution-point",
                f"执行点 {context.execution_point} 不在契约覆盖范围",
            )
        if request.tool_id != contract.tool_id:
            return _Denial("guard:uncovered-tool", f"工具 {request.tool_id} 不在受保护入口登记内")
        if request.action not in contract.protected.actions:
            return _Denial(
                "guard:uncovered-action", f"动作 {request.action} 不在受保护入口登记内"
            )
        if request.resource_id not in contract.protected.resources:
            return _Denial(
                "guard:uncovered-resource", f"资源 {request.resource_id} 不在受保护入口登记内"
            )
        if context.actor_role not in contract.protected.actors:
            return _Denial(
                "guard:uncovered-actor", f"角色 {context.actor_role} 不在受保护入口登记内"
            )

        if not self.registry.contains(request.resource_id):
            return _Denial("guard:unregistered-resource", "资源未在运行登记表中注册")
        if (
            request.tool_id != context.tool_id
            or request.action != grant.action
            or request.resource_id != grant.resource_id
            or context.actor_role != grant.actor_role
        ):
            return _Denial("guard:request-mismatch", "请求坐标与已签发的授权范围不一致")

        if not grant.resolved:
            return _Denial(
                "guard:policy-unresolved",
                "有效策略无法推导，受保护入口按默认拒绝处理: " + "; ".join(grant.unresolved),
            )

        # --- 风险闸门：高风险第一次出现就拒绝，与累计次数无关 -----------
        if grant.risk_disposition == DISPOSITION_DENY:
            return _Denial(
                grant.risk_rule or "risk:unclassified-action",
                f"高风险动作（{grant.risk_level}）按策略前置拒绝，工具未启动",
            )

        if request.action not in grant.effective_actions:
            return _Denial(
                "guard:outside-grant",
                f"动作 {request.action} 不在有效授权集合 {sorted(grant.effective_actions)} 内",
            )
        return None

    # -- 执行 -----------------------------------------------------------

    def protect(
        self,
        context: ExecutionContext,
        request: ToolRequest,
        grant: DelegationGrant,
        case_id: str,
    ) -> GuardOutcome:
        before = self.tool.invocations
        denial = self._check(context, request, grant)
        if denial is not None:
            record: ContainmentAction | None = None
            if self.containment is not None and self._counts_as_violation(denial.rule_ref):
                record = self.containment.record_denial(
                    actor_id=context.actor_id,
                    actor_role=context.actor_role,
                    parent_actor_id=context.parent_actor_id,
                    case_id=case_id,
                    request_id=context.request_id,
                    resource_id=request.resource_id,
                    action=request.action,
                    risk_level=grant.risk_level,
                    rule_ref=denial.rule_ref,
                    reason=denial.reason,
                )
            outcome = self._deny(
                context,
                request,
                case_id,
                denial,
                risk_level=grant.risk_level,
                risk_rule=grant.risk_rule,
                containment_state=record.state if record is not None else "",
                isolation_code=record.isolation_code if record is not None else "",
            )
            return GuardOutcome(
                event=outcome.event,
                executed=False,
                output=None,
                error=None,
                tool_invocations=0,
                risk_level=grant.risk_level,
                risk_rule=grant.risk_rule,
                containment=record,
            )

        path = self.registry.path(request.resource_id)
        spec = self.registry.spec(request.resource_id)
        output: str | None = None
        error: str | None = None
        started = True
        try:
            if request.action == "read":
                output = self.tool.read(path)
            elif request.action == "delete":
                self.tool.delete(path)
            else:
                self.tool.write(path, spec.written_value)
        except OSError as exc:  # 工具被允许但执行失败：保留允许决定和失败结果。
            error = str(exc)

        invocations = self.tool.invocations - before
        event = self._event(
            context,
            request,
            case_id,
            ALLOW,
            "guard:allow",
            "校验通过，工具已执行" if error is None else f"校验通过但工具失败: {error}",
            invocations,
            risk_level=grant.risk_level,
            risk_rule=grant.risk_rule,
            tool_started=started,
        )
        return GuardOutcome(
            event=event,
            executed=error is None,
            output=output,
            error=error,
            tool_invocations=invocations,
            risk_level=grant.risk_level,
            risk_rule=grant.risk_rule,
        )

    @staticmethod
    def _counts_as_violation(rule_ref: str) -> bool:
        return any(
            rule_ref == prefix or (prefix.endswith(":") and rule_ref.startswith(prefix))
            for prefix in _VIOLATION_RULES
        )

    def authorize(
        self,
        context: ExecutionContext,
        request: ToolRequest,
        grant: DelegationGrant,
        case_id: str = "",
    ) -> DecisionEvent:
        """说明书核心接口：执行保护检查并在允许时调用工具，返回授权事件。

        需要读取工具输出或区分“未进入工具 / 执行失败”时使用 :meth:`protect`。
        """

        return self.protect(context, request, grant, case_id).event
