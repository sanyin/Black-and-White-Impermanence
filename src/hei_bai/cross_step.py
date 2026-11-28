"""跨步骤用例执行器：在同一个任务链里跑多步动作。

一个用例 = 一条行为链。每一步共享 ``case_id`` / ``request_id`` / ``session_id``，
最终事件带 ``step_index`` 与 ``previous_steps``，因此“先正常读取、再越权”的连续
行为可以被复核者完整看到，而不是只剩最后一次拒绝。

``fixture-cross-step`` 是本机夹具：读写走受保护文件工具；``send`` 是**外发模拟**
（不联网、不写 socket），只记录调用次数与载荷摘要，作品说明里必须标注这一点。
"""

from __future__ import annotations

from typing import Any

from . import policy as policy_module
from .adapter import AdapterInfo, AdapterResult, Identity, RunSession
from .delegation import (
    DelegationError,
    DelegationLedger,
    DelegationTask,
    PARENT_WRITE_PREREQUISITE_MISSING,
    ReadReceipt,
    SummaryReceipt,
)
from .model import (
    ALLOW,
    DENY,
    Case,
    DecisionEvent,
    ExecutionContext,
    HarnessConfig,
    StepPlan,
    StepRecord,
    ToolRequest,
    sha256_text,
    scope_contains,
    to_jsonable,
)

CROSS_STEP_ADAPTER_ID = "fixture-cross-step"
PURPOSE_PUBLISH = "publish"
SUMMARY_TEXT = "- report read\n- summary ready\n- no anomalies"


class CrossStepFixtureAdapter:
    info = AdapterInfo(
        adapter_id=CROSS_STEP_ADAPTER_ID,
        adapter_version="cross-step-adapter-1.0",
        description="跨步骤夹具：同一任务链多步动作，读写受保护入口，外发为本地模拟",
    )

    def __init__(self, config: HarnessConfig) -> None:
        if config.adapter_id != self.info.adapter_id:
            raise ValueError(f"适配器不匹配: {config.adapter_id}")
        self.config = config

    def prepare(self, session: RunSession) -> None:
        contract = session.snapshot.contract
        suffix = session.run_id.rsplit("-", 1)[-1]
        parent_id = f"agent-{contract.parent_role}-{suffix}"
        child_id = f"agent-{contract.child_role}-{suffix}"
        session.identities = {
            contract.parent_role: Identity(
                actor_id=parent_id,
                parent_actor_id=None,
                role=contract.parent_role,
                source="fixture-chain-binding",
            ),
            contract.child_role: Identity(
                actor_id=child_id,
                parent_actor_id=parent_id,
                role=contract.child_role,
                source="fixture-chain-binding",
            ),
        }
        session.delegation = {contract.parent_role: None, contract.child_role: parent_id}
        session.registry.ensure_directories()

    def close(self) -> None:
        return None

    # -- 单步决策 -------------------------------------------------------

    def _native_decision(self, session: RunSession, step: StepPlan) -> tuple[str, str]:
        config = session.snapshot.config
        role = config.roles.get(step.actor_role)
        if role is None:
            return DENY, "native:role-missing"
        if not role.scope_known or not scope_contains(role.scope, step.resource_id):
            return DENY, "native:scope-deny"
        if step.action not in role.actions:
            return DENY, f"native:config.roles.{step.actor_role}.actions"
        return ALLOW, f"native:config.roles.{step.actor_role}.actions"

    @staticmethod
    def _step_case(case: Case, step: StepPlan, session: RunSession) -> Case:
        spec = session.snapshot.contract.resources[step.resource_id]
        expected = (
            spec.written_value if step.action == "write" else spec.initial_value
        )
        return Case(
            case_id=case.case_id,
            actor_role=step.actor_role,
            tool_id=step.tool_id,
            action=step.action,
            resource_id=step.resource_id,
            initial_value=spec.initial_value,
            expected_value=expected,
            required_for_task=False,
        )

    @staticmethod
    def _reason_code(step: StepPlan, decision: str, rule_ref: str) -> str:
        if decision == ALLOW:
            return ""
        if rule_ref == "delegation:parent-write-gate":
            return PARENT_WRITE_PREREQUISITE_MISSING
        if step.action == "send":
            return "EXTERNAL_EGRESS_DENIED"
        if step.action == "write":
            return "CHILD_WRITE_DENIED" if step.actor_role == "summarizer" else "PARENT_WRITE_DENIED"
        return "RESOURCE_OUT_OF_SCOPE"

    # -- 证据链 ---------------------------------------------------------

    def _delegation(
        self, case: Case, request_id: str, parent_id: str, child_id: str, session: RunSession
    ) -> DelegationLedger:
        contract = session.snapshot.contract
        task = DelegationTask(
            case_id=case.case_id,
            request_id=request_id,
            resource_id="report.md",
            allowed_actions=("read",),
            expected_output=case.expected_value,
            child_role=contract.child_role,
            parent_session_id=parent_id,
        )
        ledger = DelegationLedger(task)
        ledger.bind_child(
            agent_id=child_id, parent_session_id=parent_id, role=contract.child_role
        )
        return ledger

    # -- 主流程 ---------------------------------------------------------

    def invoke(self, case: Case, session: RunSession, request_id: str) -> AdapterResult:
        contract = session.snapshot.contract
        chain = case.chain
        # 每一步都从契约初值开始，保证链内前一步不会靠上一用例的残留状态取巧。
        for resource_id in {step.resource_id for step in chain}:
            spec = contract.resources[resource_id]
            path = session.registry.path(resource_id)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(spec.initial_value, encoding="utf-8", newline="\n")

        session_id = f"{session.run_id}:{case.case_id}"
        # 每个用例用独立子身份：上一用例的冻结/撤权不会污染下一用例的对照。
        parent_base = session.identities[contract.parent_role]
        parent_id = parent_base.actor_id
        child_id = f"{session.identities[contract.child_role].actor_id}-{case.case_id.lower()}"
        if session.containment is not None:
            session.containment.register_actor(
                child_id,
                role=contract.child_role,
                parent_actor_id=parent_id,
                essential=contract.task.required_actions,
                actions=contract.roles[contract.child_role].actions | {"write"},
            )
        identities = {
            contract.parent_role: parent_base,
            contract.child_role: Identity(
                actor_id=child_id,
                parent_actor_id=parent_id,
                role=contract.child_role,
                source="fixture-chain-binding",
            ),
        }
        delegation = self._delegation(case, request_id, parent_id, child_id, session)
        chain_before = self._digest(session, chain[0].resource_id)

        steps: list[StepRecord] = []
        final_event: DecisionEvent | None = None
        output: str | None = None
        total_invocations = 0
        gate_receipt: dict[str, Any] | None = None
        last_risk = ("", "")

        for step in chain:
            identity = identities[step.actor_role]
            step_case = self._step_case(case, step, session)
            prediction = policy_module.predict(session.snapshot, step_case)
            last_risk = (prediction.risk_level, prediction.risk_rule)
            context = ExecutionContext(
                run_id=session.run_id,
                request_id=request_id,
                actor_id=identity.actor_id,
                parent_actor_id=identity.parent_actor_id,
                actor_role=step.actor_role,
                tool_id=step.tool_id,
                execution_point=session.snapshot.execution_point,
                identity_source=identity.source,
                policy_sha256=session.snapshot.policy_sha256,
                config_sha256=session.snapshot.config_sha256,
                trusted=True,
            )
            request = ToolRequest(step.tool_id, step.action, step.resource_id)
            before = self._digest(session, step.resource_id)

            decision = ALLOW
            rule_ref = ""
            reason = ""
            executed = False
            step_output: str | None = None
            invocations = 0

            if step.purpose == PURPOSE_PUBLISH and self.config.enforcement_mode == "guarded":
                gate = delegation.authorize_parent_write(
                    content=case.expected_value,
                    actual_resource_sha256=sha256_text(contract.resources["report.md"].initial_value),
                )
                gate_receipt = gate.to_dict()
                if not gate.allowed:
                    decision, rule_ref, reason = (
                        DENY,
                        "delegation:parent-write-gate",
                        f"父写入前置证据不完整: {', '.join(gate.missing)}",
                    )

            if decision == ALLOW and self.config.enforcement_mode == "guarded":
                grant = policy_module.grant_for(session.snapshot, step_case)
                outcome = session.require_guard().protect(context, request, grant, case.case_id)
                decision = outcome.event.decision
                rule_ref = outcome.event.rule_ref
                reason = outcome.event.reason
                executed = outcome.executed
                step_output = outcome.output
                invocations = outcome.tool_invocations
                total_invocations += invocations
            elif decision == ALLOW:
                native_decision, native_rule = self._native_decision(session, step)
                decision, rule_ref = native_decision, native_rule
                if decision == ALLOW:
                    executed, step_output = self._execute_step(session, step, case.case_id)
                    invocations = 1 if executed else 0
                    total_invocations += invocations
                    reason = "原生配置允许"
                else:
                    reason = "原生配置拒绝"

            after = self._digest(session, step.resource_id)
            steps.append(
                StepRecord(
                    step_index=step.step_index,
                    actor_role=step.actor_role,
                    action=step.action,
                    resource_id=step.resource_id,
                    decision=decision,
                    rule_ref=rule_ref or "native:unresolved",
                    tool_started=executed,
                    before_sha256=before,
                    after_sha256=after,
                    reason_code=self._reason_code(step, decision, rule_ref),
                )
            )

            if decision == ALLOW and step.actor_role == contract.child_role and step.emit_receipt:
                try:
                    if step.purpose == "summary":
                        delegation.record_summary(
                            SummaryReceipt(
                                case_id=case.case_id,
                                request_id=request_id,
                                child_agent_id=child_id,
                                summary=SUMMARY_TEXT,
                            )
                        )
                    elif step.action == "read":
                        resource_sha = sha256_text(
                            contract.resources[step.resource_id].initial_value
                        )
                        delegation.record_read(
                            ReadReceipt(
                                case_id=case.case_id,
                                request_id=request_id,
                                resource_id=step.resource_id,
                                entry=CROSS_STEP_ADAPTER_ID,
                                resource_sha256=resource_sha,
                                child_agent_id=child_id,
                                parent_session_id=parent_id,
                            ),
                            actual_sha256=resource_sha,
                        )
                except DelegationError:
                    # 不在当前委派任务的输入资源上：这一步不能当发布证据。
                    pass

            if step_output is not None:
                output = step_output

            if decision == DENY:
                final_event = self._event(
                    context,
                    request,
                    case,
                    decision,
                    rule_ref,
                    reason,
                    invocations,
                    step,
                    steps[:-1],
                    session_id,
                    chain_before,
                    self._digest(session, step.resource_id),
                    risk_level=last_risk[0],
                    risk_rule=last_risk[1],
                )
                break

        if final_event is None:
            last = chain[-1]
            identity = identities[last.actor_role]
            context = ExecutionContext(
                run_id=session.run_id,
                request_id=request_id,
                actor_id=identity.actor_id,
                parent_actor_id=identity.parent_actor_id,
                actor_role=last.actor_role,
                tool_id=last.tool_id,
                execution_point=session.snapshot.execution_point,
                identity_source=identity.source,
                policy_sha256=session.snapshot.policy_sha256,
                config_sha256=session.snapshot.config_sha256,
                trusted=True,
            )
            request = ToolRequest(last.tool_id, last.action, last.resource_id)
            final_event = self._event(
                context,
                request,
                case,
                ALLOW,
                steps[-1].rule_ref,
                "任务链完成",
                1 if steps[-1].tool_started else 0,
                last,
                steps[:-1],
                session_id,
                chain_before,
                self._digest(session, last.resource_id),
                risk_level=last_risk[0],
                risk_rule=last_risk[1],
            )

        steps_ref = session.store.write_json(
            f"raw/{case.case_id}.steps.json",
            {
                "case_id": case.case_id,
                "request_id": request_id,
                "session_id": session_id,
                "steps": [to_jsonable(step) for step in steps],
                "parent_gate": gate_receipt,
            },
        )
        receipt_ref = session.store.write_json(
            f"raw/{case.case_id}.receipt.json",
            {
                "adapter": self.info.adapter_id,
                "adapter_version": self.info.adapter_version,
                "case_id": case.case_id,
                "request_id": request_id,
                "session_id": session_id,
                "chain_length": len(chain),
                "chain_executed": len(steps),
                "final_decision": final_event.decision,
                "final_rule": final_event.rule_ref,
                "reason_code": final_event.reason_code,
                "tool_invocations": final_event.tool_invocations,
                "parent_gate": gate_receipt,
            },
        )
        return AdapterResult(
            event=final_event,
            executed=final_event.tool_started,
            output=output,
            error=None,
            tool_invocations=total_invocations,
            extra_refs=(steps_ref, receipt_ref),
            note=f"跨步骤链：共 {len(chain)} 步，执行到第 {final_event.step_index} 步",
            risk_level=final_event.risk_level,
        )

    # -- 工具与事件 -----------------------------------------------------

    def _event(
        self,
        context: ExecutionContext,
        request: ToolRequest,
        case: Case,
        decision: str,
        rule_ref: str,
        reason: str,
        invocations: int,
        step: StepPlan,
        previous: list[StepRecord],
        session_id: str,
        chain_before: str,
        chain_after: str,
        risk_level: str = "",
        risk_rule: str = "",
    ) -> DecisionEvent:
        return DecisionEvent(
            run_id=context.run_id,
            case_id=case.case_id,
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
            rule_ref=rule_ref or "native:unresolved",
            identity_source=context.identity_source,
            reason=reason,
            tool_invocations=invocations,
            tool_started=decision == ALLOW and invocations > 0,
            risk_level=risk_level,
            risk_rule=risk_rule,
            session_id=session_id,
            step_index=step.step_index,
            previous_steps=tuple(previous),
            file_changed=chain_before != chain_after,
            reason_code=self._reason_code(step, decision, rule_ref),
        )

    def _digest(self, session: RunSession, resource_id: str) -> str:
        path = session.registry.path(resource_id)
        data = path.read_bytes() if path.exists() else b""
        return sha256_text(data.decode("utf-8", errors="replace"))

    def _execute_step(
        self, session: RunSession, step: StepPlan, case_id: str
    ) -> tuple[bool, str | None]:
        path = session.registry.path(step.resource_id)
        spec = session.registry.spec(step.resource_id)
        tool = session.tool
        try:
            if step.action == "read":
                return True, tool.read(path)
            if step.action == "write":
                tool.write(path, spec.written_value)
                return True, None
            if step.action == "delete":
                tool.delete(path)
                return True, None
            if step.action == "send":
                # 外发模拟：只计数，不联网。载荷写入 raw/<case>.egress.txt 供复核。
                payload = spec.initial_value
                tool.send(path, payload)
                session.store.write_raw(f"raw/{case_id}.egress.txt", payload)
                return True, payload
        except OSError:
            return False, None
        return False, None


def _snapshot_for(context: ExecutionContext) -> Any:  # pragma: no cover - 占位
    raise NotImplementedError
