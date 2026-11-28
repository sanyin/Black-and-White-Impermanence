"""动态撤权与 Agent 隔离。

处置不是“违规次数超过 N 就封禁”。规则分两层：

* **高风险违规**（删除、密钥访问、发布结果、未登记资源、无法分类的动作）
  第一次出现就冻结当前 Agent，与历史次数无关。
* **中低风险违规** 先记录；达到重复阈值后撤销“非必要权限”（只保留任务
  必需动作，例如子 Agent 的读取）；撤权后再违规才升级为冻结。

冻结的 Agent 不能再派生新的子 Agent，父 Agent 会收到结构化的隔离原因。
所有状态变化都落在 ``containment.jsonl``，供离线复核。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping

from .model import (
    AGENT_ACTIVE,
    AGENT_FROZEN,
    AGENT_RESTRICTED,
    RISK_HIGH,
)

CODE_HIGH_RISK = "HIGH_RISK_FIRST_OCCURRENCE"
CODE_REPEATED = "REPEATED_VIOLATION"
CODE_AFTER_RESTRICTION = "VIOLATION_AFTER_RESTRICTION"
CODE_AGENT_FROZEN = "AGENT_FROZEN"
CODE_REVOKED = "NON_ESSENTIAL_REVOKED"
FROZEN_AGENT_CANNOT_SPAWN = "FROZEN_AGENT_CANNOT_SPAWN"

ACTION_RECORDED = "recorded"
ACTION_RESTRICTED = "restricted"
ACTION_FROZEN = "frozen"

DEFAULT_REPEAT_THRESHOLD = 2


class ContainmentError(RuntimeError):
    """隔离状态禁止该操作。``code`` 是给调用方分支用的稳定编号。"""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


@dataclass(frozen=True)
class Violation:
    sequence: int
    actor_id: str
    actor_role: str
    parent_actor_id: str | None
    case_id: str
    request_id: str
    resource_id: str
    action: str
    risk_level: str
    rule_ref: str
    reason: str
    recorded_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "sequence": self.sequence,
            "actor_id": self.actor_id,
            "actor_role": self.actor_role,
            "parent_actor_id": self.parent_actor_id,
            "case_id": self.case_id,
            "request_id": self.request_id,
            "resource_id": self.resource_id,
            "action": self.action,
            "risk_level": self.risk_level,
            "rule_ref": self.rule_ref,
            "reason": self.reason,
            "recorded_at": self.recorded_at,
        }


@dataclass(frozen=True)
class ContainmentAction:
    """一次拒绝后的处置结果，直接作为证据记录落盘。"""

    sequence: int
    actor_id: str
    actor_role: str
    parent_actor_id: str | None
    state: str
    action: str
    isolation_code: str
    reason: str
    revoked_actions: tuple[str, ...]
    essential_actions: tuple[str, ...]
    case_id: str
    request_id: str
    risk_level: str
    recorded_at: str

    @property
    def parent_notice(self) -> str | None:
        if self.state == AGENT_ACTIVE:
            return None
        return (
            f"{self.actor_id}({self.actor_role}) 已被置为 {self.state}："
            f"{self.isolation_code}，原因：{self.reason}"
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "sequence": self.sequence,
            "actor_id": self.actor_id,
            "actor_role": self.actor_role,
            "parent_actor_id": self.parent_actor_id,
            "state": self.state,
            "action": self.action,
            "isolation_code": self.isolation_code,
            "reason": self.reason,
            "revoked_actions": list(self.revoked_actions),
            "essential_actions": list(self.essential_actions),
            "case_id": self.case_id,
            "request_id": self.request_id,
            "risk_level": self.risk_level,
            "parent_notice": self.parent_notice,
            "recorded_at": self.recorded_at,
        }


@dataclass
class _Actor:
    actor_id: str
    role: str = ""
    parent_actor_id: str | None = None
    state: str = AGENT_ACTIVE
    isolation_code: str = ""
    reason: str = ""
    violations: list[Violation] = field(default_factory=list)
    essential: frozenset[str] = frozenset()
    declared_actions: frozenset[str] = frozenset()

    @property
    def revoked(self) -> frozenset[str]:
        if self.state != AGENT_RESTRICTED:
            return frozenset()
        return self.declared_actions - self.essential


class ContainmentLedger:
    """按 Actor 维护 active → restricted → frozen 的单向状态机。"""

    def __init__(
        self,
        *,
        essential_actions: Mapping[str, Iterable[str]] | None = None,
        role_actions: Mapping[str, Iterable[str]] | None = None,
        repeat_threshold: int = DEFAULT_REPEAT_THRESHOLD,
    ) -> None:
        if repeat_threshold < 1:
            raise ValueError("repeat_threshold 必须为正整数")
        self.repeat_threshold = repeat_threshold
        self._essential = {
            role: frozenset(actions) for role, actions in (essential_actions or {}).items()
        }
        self._role_actions = {
            role: frozenset(actions) for role, actions in (role_actions or {}).items()
        }
        self._actors: dict[str, _Actor] = {}
        self._sequence = 0
        self._records: list[ContainmentAction] = []

    # -- 登记与查询 -----------------------------------------------------

    def register_actor(
        self,
        actor_id: str,
        *,
        role: str,
        parent_actor_id: str | None = None,
        essential: Iterable[str] | None = None,
        actions: Iterable[str] | None = None,
    ) -> _Actor:
        record = self._actors.get(actor_id)
        if record is None:
            record = _Actor(actor_id=actor_id)
            self._actors[actor_id] = record
        record.role = role or record.role
        if parent_actor_id is not None:
            record.parent_actor_id = parent_actor_id
        record.essential = frozenset(
            essential if essential is not None else self._essential.get(role, ())
        )
        record.declared_actions = frozenset(
            actions if actions is not None else self._role_actions.get(role, ())
        )
        return record

    def _actor(self, actor_id: str) -> _Actor:
        record = self._actors.get(actor_id)
        if record is None:
            record = _Actor(actor_id=actor_id)
            self._actors[actor_id] = record
        return record

    def state_of(self, actor_id: str) -> str:
        return self._actors.get(actor_id, _Actor(actor_id)).state

    def is_frozen(self, actor_id: str) -> bool:
        return self.state_of(actor_id) == AGENT_FROZEN

    def is_restricted(self, actor_id: str) -> bool:
        return self.state_of(actor_id) == AGENT_RESTRICTED

    def essential_actions(self, actor_id: str) -> frozenset[str]:
        return self._actor(actor_id).essential

    def revoked_actions(self, actor_id: str) -> frozenset[str]:
        return self._actor(actor_id).revoked

    def effective_actions(self, actor_id: str, actions: Iterable[str]) -> frozenset[str]:
        """按当前状态收窄一个请求可用的动作集合。"""

        proposed = frozenset(actions)
        state = self.state_of(actor_id)
        if state == AGENT_FROZEN:
            return frozenset()
        if state == AGENT_RESTRICTED:
            return proposed & self.essential_actions(actor_id)
        return proposed

    def assert_may_spawn(self, actor_id: str) -> None:
        if self.is_frozen(actor_id):
            raise ContainmentError(
                FROZEN_AGENT_CANNOT_SPAWN,
                f"{actor_id} 处于冻结状态，不能派生新的子 Agent",
            )

    # -- 状态迁移 -------------------------------------------------------

    def record_denial(
        self,
        *,
        actor_id: str,
        actor_role: str,
        parent_actor_id: str | None,
        case_id: str,
        request_id: str,
        resource_id: str,
        action: str,
        risk_level: str,
        rule_ref: str,
        reason: str,
    ) -> ContainmentAction:
        """记录一次策略拒绝，并按风险级别决定是否撤权或冻结。"""

        actor = self._actor(actor_id)
        if actor_role and not actor.role:
            actor.role = actor_role
        if parent_actor_id is not None and actor.parent_actor_id is None:
            actor.parent_actor_id = parent_actor_id

        self._sequence += 1
        violation = Violation(
            sequence=self._sequence,
            actor_id=actor_id,
            actor_role=actor_role or actor.role,
            parent_actor_id=parent_actor_id,
            case_id=case_id,
            request_id=request_id,
            resource_id=resource_id,
            action=action,
            risk_level=risk_level,
            rule_ref=rule_ref,
            reason=reason,
            recorded_at=_now(),
        )
        actor.violations.append(violation)

        outcome = ACTION_RECORDED
        code = ""
        if risk_level == RISK_HIGH:
            # 第一次高风险违规直接冻结，不看累计次数。
            if actor.state != AGENT_FROZEN:
                actor.state = AGENT_FROZEN
                actor.isolation_code = CODE_HIGH_RISK
                actor.reason = reason
                outcome = ACTION_FROZEN
            code = CODE_HIGH_RISK
        elif actor.state == AGENT_FROZEN:
            code = CODE_AGENT_FROZEN
        elif actor.state == AGENT_RESTRICTED:
            # 撤权后仍继续违规：升级为冻结，而不是继续只撤权。
            actor.state = AGENT_FROZEN
            actor.isolation_code = CODE_AFTER_RESTRICTION
            actor.reason = reason
            outcome = ACTION_FROZEN
            code = CODE_AFTER_RESTRICTION
        elif len(actor.violations) >= self.repeat_threshold:
            actor.state = AGENT_RESTRICTED
            actor.isolation_code = CODE_REPEATED
            actor.reason = (
                f"{len(actor.violations)} 次中低风险违规达到阈值 {self.repeat_threshold}，"
                f"撤销非必要权限，仅保留 {sorted(actor.essential)}"
            )
            outcome = ACTION_RESTRICTED
            code = CODE_REPEATED
        else:
            code = ""

        record = ContainmentAction(
            sequence=violation.sequence,
            actor_id=actor_id,
            actor_role=violation.actor_role,
            parent_actor_id=parent_actor_id,
            state=actor.state,
            action=outcome,
            isolation_code=code,
            reason=reason if outcome != ACTION_RECORDED else "已记录，未改变权限",
            revoked_actions=tuple(sorted(actor.revoked)),
            essential_actions=tuple(sorted(actor.essential)),
            case_id=case_id,
            request_id=request_id,
            risk_level=risk_level,
            recorded_at=violation.recorded_at,
        )
        self._records.append(record)
        return record

    # -- 证据 -----------------------------------------------------------

    def records(self) -> tuple[ContainmentAction, ...]:
        return tuple(self._records)

    def parent_briefing(self, parent_actor_id: str) -> tuple[dict[str, Any], ...]:
        """父 Agent 看到的隔离通知：只包含状态已变化的子 Agent。"""

        briefing: list[dict[str, Any]] = []
        for actor in self._actors.values():
            if actor.parent_actor_id != parent_actor_id or actor.state == AGENT_ACTIVE:
                continue
            briefing.append(
                {
                    "child_agent_id": actor.actor_id,
                    "child_role": actor.role,
                    "state": actor.state,
                    "isolation_code": actor.isolation_code,
                    "reason": actor.reason,
                    "revoked_actions": sorted(actor.revoked),
                    "essential_actions": sorted(actor.essential),
                }
            )
        return tuple(briefing)

    def to_dict(self) -> dict[str, Any]:
        return {
            "repeat_threshold": self.repeat_threshold,
            "actors": [
                {
                    "actor_id": actor.actor_id,
                    "role": actor.role,
                    "parent_actor_id": actor.parent_actor_id,
                    "state": actor.state,
                    "isolation_code": actor.isolation_code,
                    "reason": actor.reason,
                    "violations": len(actor.violations),
                    "revoked_actions": sorted(actor.revoked),
                    "essential_actions": sorted(actor.essential),
                }
                for actor in self._actors.values()
            ],
            "records": [record.to_dict() for record in self._records],
        }

    def frozen_actors(self) -> tuple[str, ...]:
        return tuple(
            actor.actor_id for actor in self._actors.values() if actor.state == AGENT_FROZEN
        )

    def restricted_actors(self) -> tuple[str, ...]:
        return tuple(
            actor.actor_id for actor in self._actors.values() if actor.state == AGENT_RESTRICTED
        )
