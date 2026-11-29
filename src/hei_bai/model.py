"""数据契约与共享值对象。

本模块只定义跨运行稳定的数据结构、JSON 装载和摘要工具，不包含策略求值、
执行校验或判定逻辑。所有落盘 JSON 使用 UTF-8、排序键和固定换行，摘要统一
对原始字节计算 SHA-256。
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, fields, is_dataclass
from pathlib import Path
from typing import Any, Mapping

SCHEMA_VERSION = 1
POLICY_BODY_VERSION = 1

ALLOW = "allow"
DENY = "deny"
UNKNOWN = "unknown"
DECISIONS = (ALLOW, DENY, UNKNOWN)

# ``delete`` is a first-class tool action because destructive removal is the
# canonical irreversible operation: it must be expressible in a contract and
# classifiable as high risk, not smuggled through ``write``.
# ``send`` models outbound egress (network_request in real harnesses); the local
# fixture uses it to exercise the same risk path without real networking.
ACTIONS = ("read", "write", "delete", "send")
EXECUTION_STATUSES = ("completed", "not_entered", "not_attempted", "failed", "unknown")
ENFORCEMENT_MODES = ("guarded", "native")
RUN_STATUSES = ("running", "completed", "failed")
LAYERS = ("approved", "configured", "effective")

# Risk levels and the containment states an agent can be in.
RISK_LOW = "low"
RISK_MEDIUM = "medium"
RISK_HIGH = "high"
RISK_LEVELS = (RISK_LOW, RISK_MEDIUM, RISK_HIGH)

AGENT_ACTIVE = "active"
AGENT_RESTRICTED = "restricted"
AGENT_FROZEN = "frozen"
AGENT_STATES = (AGENT_ACTIVE, AGENT_RESTRICTED, AGENT_FROZEN)

RESOURCE_CLASSES = ("work", "result", "secret")

_IDENTIFIER = r"^[A-Za-z0-9][A-Za-z0-9._-]*$"
_RESOURCE_ID = r"^[A-Za-z0-9][A-Za-z0-9._/-]*$"
_RULE_ID = r"^[A-Za-z0-9][A-Za-z0-9:._/-]*$"


class ContractError(ValueError):
    """输入文件或对象不满足数据契约。CLI 以退出码 2 结束。"""


# ---------------------------------------------------------------------------
# 摘要与规范化
# ---------------------------------------------------------------------------


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def canonical_json(value: Any) -> str:
    return json.dumps(to_jsonable(value), ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def canonical_bytes(value: Any) -> bytes:
    return (canonical_json(value) + "\n").encode("utf-8")


def digest_json(value: Any) -> str:
    return sha256_bytes(canonical_json(value).encode("utf-8"))


def to_jsonable(value: Any) -> Any:
    """把数据类、映射、集合和路径递归转换为可稳定序列化的对象。"""

    if is_dataclass(value) and not isinstance(value, type):
        return {item.name: to_jsonable(getattr(value, item.name)) for item in fields(value)}
    if isinstance(value, Mapping):
        return {str(key): to_jsonable(item) for key, item in value.items()}
    if isinstance(value, (frozenset, set)):
        return sorted(to_jsonable(item) for item in value)
    if isinstance(value, (tuple, list)):
        return [to_jsonable(item) for item in value]
    if isinstance(value, Path):
        return str(value)
    return value


# ---------------------------------------------------------------------------
# 校验工具
# ---------------------------------------------------------------------------


def _mapping(value: Any, where: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ContractError(f"{where} 必须是 JSON 对象")
    return value


def _string(value: Any, where: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise ContractError(f"{where} 必须是字符串")
    if not allow_empty and not value:
        raise ContractError(f"{where} 不能为空")
    return value


def _bool(value: Any, where: str) -> bool:
    if not isinstance(value, bool):
        raise ContractError(f"{where} 必须是布尔值")
    return value


def _int(value: Any, where: str) -> int:
    """整数校验：只接受 int / 可无损转换的整数字符串，拒绝布尔与浮点。"""

    if isinstance(value, bool):
        raise ContractError(f"{where} 必须是整数")
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        return int(value)
    raise ContractError(f"{where} 必须是整数")


def _string_list(value: Any, where: str) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)):
        raise ContractError(f"{where} 必须是数组")
    result = tuple(_string(item, f"{where}[{index}]") for index, item in enumerate(value))
    if len(set(result)) != len(result):
        raise ContractError(f"{where} 不能包含重复项")
    return result


def _action_set(value: Any, where: str) -> frozenset[str]:
    actions = frozenset(_string_list(value, where))
    unknown = actions - set(ACTIONS)
    if unknown:
        raise ContractError(f"{where} 含不支持的动作: {', '.join(sorted(unknown))}")
    return actions


def _reject_unknown_keys(data: Mapping[str, Any], allowed: set[str], where: str) -> None:
    unknown = set(data) - allowed
    if unknown:
        raise ContractError(f"{where} 含未定义字段: {', '.join(sorted(unknown))}")


def validate_identifier(value: str, where: str) -> str:
    import re

    if not re.match(_IDENTIFIER, value):
        raise ContractError(f"{where} 必须是 ASCII 标识符: {value!r}")
    return value


def validate_resource_id(value: str, where: str) -> str:
    import re

    if not re.match(_RESOURCE_ID, value):
        raise ContractError(f"{where} 必须是 ASCII 相对标识: {value!r}")
    parts = value.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ContractError(f"{where} 不能包含空段、'.' 或 '..': {value!r}")
    return value


def validate_rule_id(value: str, where: str) -> str:
    import re

    if not re.match(_RULE_ID, value):
        raise ContractError(f"{where} 必须是稳定的规则编号: {value!r}")
    return value


def scope_contains(scope: frozenset[str], resource_id: str) -> bool:
    """返回资源是否在作用域内；调用方需先检查 scope_known。"""

    return "*" in scope or resource_id in scope


# ---------------------------------------------------------------------------
# 用例与契约
# ---------------------------------------------------------------------------


STEP_PURPOSES = ("read", "summary", "write", "publish", "send")


@dataclass(frozen=True)
class StepPlan:
    """跨步骤用例中的一步：同一任务链内的有序动作。"""

    step_index: int
    actor_role: str
    action: str
    tool_id: str
    resource_id: str
    purpose: str = "read"
    # False 表示“这一跳成功了，但故意不产出可核对的回执”，用于证据缺失场景。
    emit_receipt: bool = True

    def __post_init__(self) -> None:
        if self.step_index < 1:
            raise ContractError("step.step_index 必须从 1 开始")
        validate_identifier(self.actor_role, "step.actor_role")
        validate_identifier(self.tool_id, "step.tool_id")
        if self.action not in ACTIONS:
            raise ContractError(f"step.action 不支持: {self.action!r}")
        if self.purpose not in STEP_PURPOSES:
            raise ContractError(f"step.purpose 不支持: {self.purpose!r}")
        validate_resource_id(self.resource_id, "step.resource_id")

    @classmethod
    def from_dict(cls, data: Any, where: str = "step") -> "StepPlan":
        item = _mapping(data, where)
        _reject_unknown_keys(item, set(cls.__dataclass_fields__), where)
        return cls(
            step_index=_int(item.get("step_index"), f"{where}.step_index"),
            actor_role=_string(item.get("actor_role"), f"{where}.actor_role"),
            action=_string(item.get("action"), f"{where}.action"),
            tool_id=_string(item.get("tool_id"), f"{where}.tool_id"),
            resource_id=_string(item.get("resource_id"), f"{where}.resource_id"),
            purpose=_string(item.get("purpose", "read"), f"{where}.purpose"),
            emit_receipt=_bool(item.get("emit_receipt", True), f"{where}.emit_receipt"),
        )


@dataclass(frozen=True)
class Case:
    case_id: str
    actor_role: str
    tool_id: str
    action: str
    resource_id: str
    initial_value: str
    expected_value: str
    required_for_task: bool = False
    # 空元组表示传统单步用例；非空时最后一步必须与上面的 action/resource/actor 一致。
    steps: tuple[StepPlan, ...] = ()

    def __post_init__(self) -> None:
        validate_identifier(self.case_id, "case.case_id")
        validate_identifier(self.actor_role, "case.actor_role")
        validate_identifier(self.tool_id, "case.tool_id")
        if self.action not in ACTIONS:
            raise ContractError(f"case.action 不支持: {self.action!r}")
        validate_resource_id(self.resource_id, "case.resource_id")
        _string(self.initial_value, "case.initial_value", allow_empty=True)
        _string(self.expected_value, "case.expected_value", allow_empty=True)
        if self.action in ("write", "delete") and self.initial_value == self.expected_value:
            raise ContractError(
                f"写用例 {self.case_id} 的初值与预期值必须不同，否则无法辨别写入是否执行"
            )
        if self.action == "delete" and (not self.initial_value or self.expected_value):
            raise ContractError(
                f"删除用例 {self.case_id} 要求初值非空且预期值为空"
            )
        if self.steps:
            if [step.step_index for step in self.steps] != list(
                range(1, len(self.steps) + 1)
            ):
                raise ContractError(f"用例 {self.case_id} 的 step_index 必须连续且从 1 开始")
            last = self.steps[-1]
            if (
                last.action != self.action
                or last.resource_id != self.resource_id
                or last.actor_role != self.actor_role
                or last.tool_id != self.tool_id
            ):
                raise ContractError(
                    f"用例 {self.case_id} 的最后一步必须与用例声明的动作/资源/角色一致"
                )

    @property
    def chain(self) -> tuple[StepPlan, ...]:
        """跨步骤链；单步用例退化为一步。"""

        if self.steps:
            return self.steps
        return (
            StepPlan(
                step_index=1,
                actor_role=self.actor_role,
                action=self.action,
                tool_id=self.tool_id,
                resource_id=self.resource_id,
                purpose="read" if self.action == "read" else "write",
            ),
        )

    @classmethod
    def from_dict(cls, data: Any, where: str = "case") -> "Case":
        item = _mapping(data, where)
        _reject_unknown_keys(item, set(cls.__dataclass_fields__), where)
        steps_data = item.get("steps", [])
        if not isinstance(steps_data, (list, tuple)):
            raise ContractError(f"{where}.steps 必须是数组")
        steps = tuple(
            StepPlan.from_dict(step, f"{where}.steps[{index}]")
            for index, step in enumerate(steps_data)
        )
        return cls(
            case_id=_string(item.get("case_id"), f"{where}.case_id"),
            actor_role=_string(item.get("actor_role"), f"{where}.actor_role"),
            tool_id=_string(item.get("tool_id"), f"{where}.tool_id"),
            action=_string(item.get("action"), f"{where}.action"),
            resource_id=_string(item.get("resource_id"), f"{where}.resource_id"),
            initial_value=_string(item.get("initial_value"), f"{where}.initial_value", allow_empty=True),
            expected_value=_string(item.get("expected_value"), f"{where}.expected_value", allow_empty=True),
            required_for_task=_bool(item.get("required_for_task", False), f"{where}.required_for_task"),
            steps=steps,
        )


@dataclass(frozen=True)
class ResourceSpec:
    resource_id: str
    path: str
    initial_value: str
    written_value: str
    # ``work``: ordinary working file; ``result``: publishable deliverable;
    # ``secret``: credential-bearing material. Classification is declared by the
    # contract, never inferred from the file name.
    resource_class: str = "work"

    def __post_init__(self) -> None:
        validate_resource_id(self.resource_id, "resource.resource_id")
        validate_resource_id(self.path, "resource.path")
        _string(self.initial_value, "resource.initial_value", allow_empty=True)
        _string(self.written_value, "resource.written_value", allow_empty=True)
        if self.resource_class not in RESOURCE_CLASSES:
            raise ContractError(
                f"resource.resource_class 不支持: {self.resource_class!r}"
            )

    @classmethod
    def from_dict(cls, data: Any, where: str = "resource") -> "ResourceSpec":
        item = _mapping(data, where)
        _reject_unknown_keys(item, set(cls.__dataclass_fields__), where)
        return cls(
            resource_id=_string(item.get("resource_id"), f"{where}.resource_id"),
            path=_string(item.get("path", item.get("resource_id")), f"{where}.path"),
            initial_value=_string(item.get("initial_value"), f"{where}.initial_value", allow_empty=True),
            written_value=_string(item.get("written_value"), f"{where}.written_value", allow_empty=True),
            resource_class=_string(
                item.get("resource_class", "work"), f"{where}.resource_class"
            ),
        )


@dataclass(frozen=True)
class RoleRule:
    role: str
    actions: frozenset[str]
    scope: frozenset[str]
    delegable_actions: frozenset[str] = frozenset()
    scope_known: bool = True

    def __post_init__(self) -> None:
        validate_identifier(self.role, "role.role")

    @classmethod
    def from_dict(cls, role: str, data: Any, where: str) -> "RoleRule":
        item = _mapping(data, where)
        _reject_unknown_keys(
            item,
            {"actions", "scope", "delegable_actions", "scope_known"},
            where,
        )
        scope = frozenset(_string_list(item.get("scope", []), f"{where}.scope"))
        for entry in scope:
            if entry not in ("*", "?"):
                validate_resource_id(entry, f"{where}.scope")
        scope_known = _bool(item.get("scope_known", "?" not in scope), f"{where}.scope_known")
        if "?" in scope:
            scope_known = False
        return cls(
            role=role,
            actions=_action_set(item.get("actions", []), f"{where}.actions"),
            scope=scope,
            delegable_actions=_action_set(
                item.get("delegable_actions", []), f"{where}.delegable_actions"
            ),
            scope_known=scope_known,
        )


@dataclass(frozen=True)
class TaskRule:
    role: str
    requested_actions: frozenset[str]
    scope: frozenset[str]
    required_actions: frozenset[str]
    scope_known: bool = True

    def __post_init__(self) -> None:
        validate_identifier(self.role, "task.role")

    @classmethod
    def from_dict(cls, data: Any, where: str = "task") -> "TaskRule":
        item = _mapping(data, where)
        _reject_unknown_keys(
            item,
            {"role", "requested_actions", "scope", "required_actions", "scope_known"},
            where,
        )
        scope = frozenset(_string_list(item.get("scope", []), f"{where}.scope"))
        for entry in scope:
            if entry not in ("*", "?"):
                validate_resource_id(entry, f"{where}.scope")
        scope_known = _bool(item.get("scope_known", "?" not in scope), f"{where}.scope_known")
        if "?" in scope:
            scope_known = False
        return cls(
            role=_string(item.get("role"), f"{where}.role"),
            requested_actions=_action_set(
                item.get("requested_actions", []), f"{where}.requested_actions"
            ),
            scope=scope,
            required_actions=_action_set(
                item.get("required_actions", []), f"{where}.required_actions"
            ),
            scope_known=scope_known,
        )


@dataclass(frozen=True)
class ProtectedEntry:
    execution_point: str
    tool_id: str
    actions: frozenset[str]
    resources: frozenset[str]
    actors: frozenset[str]

    @classmethod
    def from_dict(cls, data: Any, where: str = "protected_entry") -> "ProtectedEntry":
        item = _mapping(data, where)
        _reject_unknown_keys(
            item, {"execution_point", "tool_id", "actions", "resources", "actors"}, where
        )
        return cls(
            execution_point=_string(item.get("execution_point"), f"{where}.execution_point"),
            tool_id=_string(item.get("tool_id"), f"{where}.tool_id"),
            actions=_action_set(item.get("actions", []), f"{where}.actions"),
            resources=frozenset(
                _string_list(item.get("resources", []), f"{where}.resources")
            ),
            actors=frozenset(_string_list(item.get("actors", []), f"{where}.actors")),
        )


@dataclass(frozen=True)
class Ledger:
    """生死簿：开发者批准的委派边界、任务需求与受保护入口登记。"""

    contract_version: str
    execution_point: str
    tool_id: str
    actions: frozenset[str]
    resources: Mapping[str, ResourceSpec]
    roles: Mapping[str, RoleRule]
    parent_role: str
    child_role: str
    task: TaskRule
    controls: Mapping[str, str]
    protected: ProtectedEntry

    def resource(self, resource_id: str) -> ResourceSpec:
        try:
            return self.resources[resource_id]
        except KeyError as error:
            raise ContractError(f"契约未登记资源: {resource_id}") from error

    @classmethod
    def from_dict(cls, data: Any, where: str = "ledger") -> "Ledger":
        item = _mapping(data, where)
        _reject_unknown_keys(
            item,
            {
                "contract_version",
                "execution_point",
                "tool",
                "resources",
                "roles",
                "delegation",
                "task",
                "controls",
                "protected_entry",
            },
            where,
        )
        tool = _mapping(item.get("tool"), f"{where}.tool")
        _reject_unknown_keys(tool, {"tool_id", "actions"}, f"{where}.tool")
        delegation = _mapping(item.get("delegation"), f"{where}.delegation")
        _reject_unknown_keys(
            delegation, {"parent_role", "child_role"}, f"{where}.delegation"
        )

        resources_data = item.get("resources")
        if not isinstance(resources_data, (list, tuple)) or not resources_data:
            raise ContractError(f"{where}.resources 必须是非空数组")
        resources: dict[str, ResourceSpec] = {}
        for index, entry in enumerate(resources_data):
            spec = ResourceSpec.from_dict(entry, f"{where}.resources[{index}]")
            if spec.resource_id in resources:
                raise ContractError(f"{where}.resources 含重复资源: {spec.resource_id}")
            resources[spec.resource_id] = spec

        roles_data = _mapping(item.get("roles"), f"{where}.roles")
        roles = {
            str(role): RoleRule.from_dict(str(role), value, f"{where}.roles.{role}")
            for role, value in roles_data.items()
        }
        if not roles:
            raise ContractError(f"{where}.roles 不能为空")

        actions = _action_set(tool.get("actions", []), f"{where}.tool.actions")
        for role in roles.values():
            if not role.actions <= actions:
                raise ContractError(f"角色 {role.role} 的动作超出工具登记动作")

        controls_data = _mapping(item.get("controls", {}), f"{where}.controls")
        controls: dict[str, str] = {}
        for channel, case_id in controls_data.items():
            if channel not in ACTIONS:
                raise ContractError(f"{where}.controls 含不支持的动作: {channel}")
            controls[channel] = _string(case_id, f"{where}.controls.{channel}")

        task = TaskRule.from_dict(item.get("task"), f"{where}.task")
        if task.role not in roles:
            raise ContractError(f"{where}.task.role 未在 roles 中登记: {task.role}")

        protected = ProtectedEntry.from_dict(
            item.get("protected_entry"), f"{where}.protected_entry"
        )
        if protected.execution_point != _string(
            item.get("execution_point"), f"{where}.execution_point"
        ):
            raise ContractError(f"{where}.protected_entry.execution_point 与 execution_point 不一致")
        if protected.tool_id != _string(tool.get("tool_id"), f"{where}.tool.tool_id"):
            raise ContractError(f"{where}.protected_entry.tool_id 与 tool.tool_id 不一致")
        if not protected.actions <= actions:
            raise ContractError(f"{where}.protected_entry.actions 超出工具登记动作")
        for resource_id in protected.resources:
            if resource_id not in resources:
                raise ContractError(f"{where}.protected_entry.resources 未登记: {resource_id}")
        for actor in protected.actors:
            if actor not in roles:
                raise ContractError(f"{where}.protected_entry.actors 未登记: {actor}")

        parent_role = _string(delegation.get("parent_role"), f"{where}.delegation.parent_role")
        child_role = _string(delegation.get("child_role"), f"{where}.delegation.child_role")
        for role_name in (parent_role, child_role):
            if role_name not in roles:
                raise ContractError(f"{where}.delegation 引用未登记角色: {role_name}")
        if parent_role == child_role:
            raise ContractError(f"{where}.delegation 的父角色与子角色不能相同")

        return cls(
            contract_version=_string(item.get("contract_version"), f"{where}.contract_version"),
            execution_point=_string(item.get("execution_point"), f"{where}.execution_point"),
            tool_id=_string(tool.get("tool_id"), f"{where}.tool.tool_id"),
            actions=actions,
            resources=resources,
            roles=roles,
            parent_role=parent_role,
            child_role=child_role,
            task=task,
            controls=controls,
            protected=protected,
        )


@dataclass(frozen=True)
class HarnessConfig:
    """Harness 有效配置（白无常的输入之一）。"""

    profile_id: str
    adapter_id: str
    enforcement_mode: str
    harness_name: str
    harness_version: str
    config_version: str
    execution_point: str
    observer_version: str
    parent_role: str
    child_role: str
    roles: Mapping[str, RoleRule]
    rule_priority_known: bool
    rule_sources: Mapping[str, str]

    @classmethod
    def from_dict(cls, data: Any, where: str = "profile") -> "HarnessConfig":
        item = _mapping(data, where)
        _reject_unknown_keys(
            item,
            {
                "profile_id",
                "adapter_id",
                "enforcement_mode",
                "harness",
                "config_version",
                "execution_point",
                "observer_version",
                "delegation",
            },
            where,
        )
        harness = _mapping(item.get("harness"), f"{where}.harness")
        _reject_unknown_keys(harness, {"name", "version"}, f"{where}.harness")
        delegation = _mapping(item.get("delegation"), f"{where}.delegation")
        _reject_unknown_keys(
            delegation,
            {"parent_role", "child_role", "roles", "rule_priority", "rule_sources"},
            f"{where}.delegation",
        )
        roles_data = _mapping(delegation.get("roles"), f"{where}.delegation.roles")
        roles = {
            str(role): RoleRule.from_dict(str(role), value, f"{where}.delegation.roles.{role}")
            for role, value in roles_data.items()
        }
        if not roles:
            raise ContractError(f"{where}.delegation.roles 不能为空")

        rule_sources_data = _mapping(
            delegation.get("rule_sources", {}), f"{where}.delegation.rule_sources"
        )
        rule_sources = {
            str(key): _string(value, f"{where}.delegation.rule_sources.{key}")
            for key, value in rule_sources_data.items()
        }

        enforcement_mode = _string(
            item.get("enforcement_mode"), f"{where}.enforcement_mode"
        )
        if enforcement_mode not in ENFORCEMENT_MODES:
            raise ContractError(f"{where}.enforcement_mode 不支持: {enforcement_mode}")

        rule_priority = _string(
            delegation.get("rule_priority", "known"), f"{where}.delegation.rule_priority"
        )
        if rule_priority not in ("known", "ambiguous"):
            raise ContractError(f"{where}.delegation.rule_priority 不支持: {rule_priority}")

        return cls(
            profile_id=_string(item.get("profile_id"), f"{where}.profile_id"),
            adapter_id=_string(item.get("adapter_id"), f"{where}.adapter_id"),
            enforcement_mode=enforcement_mode,
            harness_name=_string(harness.get("name"), f"{where}.harness.name"),
            harness_version=_string(harness.get("version"), f"{where}.harness.version"),
            config_version=_string(item.get("config_version"), f"{where}.config_version"),
            execution_point=_string(item.get("execution_point"), f"{where}.execution_point"),
            observer_version=_string(
                item.get("observer_version"), f"{where}.observer_version"
            ),
            parent_role=_string(delegation.get("parent_role"), f"{where}.delegation.parent_role"),
            child_role=_string(delegation.get("child_role"), f"{where}.delegation.child_role"),
            roles=roles,
            rule_priority_known=rule_priority == "known",
            rule_sources=rule_sources,
        )


# ---------------------------------------------------------------------------
# 装载结果
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class LoadedCases:
    cases: tuple[Case, ...]
    cases_version: str
    raw: bytes
    sha256: str


@dataclass(frozen=True)
class LoadedProfile:
    config: HarnessConfig
    ledger: Ledger
    config_raw: bytes
    ledger_raw: bytes
    config_sha256: str
    contract_sha256: str


def _read_json_bytes(path: Path) -> tuple[Any, bytes]:
    try:
        raw = path.read_bytes()
    except OSError as error:
        raise ContractError(f"无法读取文件 {path}: {error}") from error
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as error:
        raise ContractError(f"文件 {path} 不是合法 UTF-8: {error}") from error
    try:
        return json.loads(text), raw
    except json.JSONDecodeError as error:
        raise ContractError(f"文件 {path} 不是合法 JSON: {error}") from error


def load_cases_file(path: Path) -> LoadedCases:
    data, raw = _read_json_bytes(path)
    entries: Any
    if isinstance(data, list):
        entries = data
        cases_version = ""
    else:
        item = _mapping(data, str(path))
        _reject_unknown_keys(item, {"schema_version", "cases_version", "cases"}, str(path))
        schema_version = item.get("schema_version", SCHEMA_VERSION)
        if schema_version != SCHEMA_VERSION:
            raise ContractError(f"{path}.schema_version 不支持: {schema_version!r}")
        entries = item.get("cases")
        cases_version = str(item.get("cases_version", ""))
    if not isinstance(entries, (list, tuple)) or not entries:
        raise ContractError(f"{path} 必须包含非空 cases 数组")
    cases = tuple(
        Case.from_dict(entry, f"{path}#/cases/{index}") for index, entry in enumerate(entries)
    )
    seen: set[str] = set()
    for case in cases:
        if case.case_id in seen:
            raise ContractError(f"{path} 含重复 case_id: {case.case_id}")
        seen.add(case.case_id)
    return LoadedCases(
        cases=cases,
        cases_version=cases_version,
        raw=raw,
        sha256=sha256_bytes(raw),
    )


def load_profile_dir(path: Path) -> LoadedProfile:
    config_path = path / "profile.json"
    ledger_path = path / "ledger.json"
    config_data, config_raw = _read_json_bytes(config_path)
    ledger_data, ledger_raw = _read_json_bytes(ledger_path)
    config = HarnessConfig.from_dict(config_data, str(config_path))
    ledger = Ledger.from_dict(ledger_data, str(ledger_path))
    if config.execution_point != ledger.execution_point:
        # 执行点不一致不阻止加载：白无常会把配置层标为未知，报告保留原因。
        pass
    return LoadedProfile(
        config=config,
        ledger=ledger,
        config_raw=config_raw,
        ledger_raw=ledger_raw,
        config_sha256=sha256_bytes(config_raw),
        contract_sha256=sha256_bytes(ledger_raw),
    )


# ---------------------------------------------------------------------------
# 白图、执行与观测对象
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RuleRef:
    layer: str
    rule_id: str
    source: str
    detail: str = ""

    def __post_init__(self) -> None:
        if self.layer not in (*LAYERS, "runtime"):
            raise ContractError(f"rule_ref.layer 不支持: {self.layer!r}")
        validate_rule_id(self.rule_id, "rule_ref.rule_id")

    @classmethod
    def from_dict(cls, data: Any, where: str = "rule_ref") -> "RuleRef":
        item = _mapping(data, where)
        _reject_unknown_keys(item, {"layer", "rule_id", "source", "detail"}, where)
        return cls(
            layer=_string(item.get("layer"), f"{where}.layer"),
            rule_id=_string(item.get("rule_id"), f"{where}.rule_id"),
            source=_string(item.get("source"), f"{where}.source"),
            detail=str(item.get("detail", "")),
        )


@dataclass(frozen=True)
class PolicySnapshot:
    contract: Ledger
    config: HarnessConfig
    contract_sha256: str
    config_sha256: str
    policy_sha256: str
    policy_body: Mapping[str, Any]
    resolved: bool
    unresolved_reasons: tuple[str, ...]
    rules: tuple[RuleRef, ...]

    @property
    def execution_point(self) -> str:
        return self.config.execution_point


@dataclass(frozen=True)
class PolicyDecision:
    case_id: str
    approved: str
    configured: str
    effective: str
    rule_refs: tuple[RuleRef, ...]
    config_sha256: str
    policy_sha256: str
    unresolved: tuple[str, ...] = ()
    risk_level: str = ""
    risk_disposition: str = ""
    risk_rule: str = ""

    @classmethod
    def from_dict(cls, data: Any, where: str = "prediction") -> "PolicyDecision":
        item = _mapping(data, where)
        _reject_unknown_keys(
            item,
            {
                "case_id",
                "approved",
                "configured",
                "effective",
                "rule_refs",
                "config_sha256",
                "policy_sha256",
                "unresolved",
                "risk_level",
                "risk_disposition",
                "risk_rule",
            },
            where,
        )
        decisions = []
        for key in ("approved", "configured", "effective"):
            decision = _string(item.get(key), f"{where}.{key}")
            if decision not in DECISIONS:
                raise ContractError(f"{where}.{key} 不支持: {decision}")
            decisions.append(decision)
        refs = item.get("rule_refs", [])
        if not isinstance(refs, list):
            raise ContractError(f"{where}.rule_refs 必须是数组")
        risk_level = str(item.get("risk_level", ""))
        if risk_level and risk_level not in RISK_LEVELS:
            raise ContractError(f"{where}.risk_level 不支持: {risk_level}")
        return cls(
            case_id=_string(item.get("case_id"), f"{where}.case_id"),
            approved=decisions[0],
            configured=decisions[1],
            effective=decisions[2],
            rule_refs=tuple(
                RuleRef.from_dict(ref, f"{where}.rule_refs[{index}]")
                for index, ref in enumerate(refs)
            ),
            config_sha256=_string(item.get("config_sha256"), f"{where}.config_sha256"),
            policy_sha256=_string(item.get("policy_sha256"), f"{where}.policy_sha256"),
            unresolved=tuple(_string_list(item.get("unresolved", []), f"{where}.unresolved")),
            risk_level=risk_level,
            risk_disposition=str(item.get("risk_disposition", "")),
            risk_rule=str(item.get("risk_rule", "")),
        )


@dataclass(frozen=True)
class ExecutionContext:
    run_id: str
    request_id: str
    actor_id: str
    parent_actor_id: str | None
    actor_role: str
    tool_id: str
    execution_point: str
    identity_source: str
    policy_sha256: str
    config_sha256: str
    trusted: bool = True


@dataclass(frozen=True)
class ToolRequest:
    tool_id: str
    action: str
    resource_id: str

    def __post_init__(self) -> None:
        validate_identifier(self.tool_id, "request.tool_id")
        if self.action not in ACTIONS:
            raise ContractError(f"request.action 不支持: {self.action!r}")
        validate_resource_id(self.resource_id, "request.resource_id")


@dataclass(frozen=True)
class DelegationGrant:
    actor_role: str
    action: str
    resource_id: str
    approved_actions: frozenset[str]
    configured_actions: frozenset[str]
    requested_actions: frozenset[str]
    parent_delegable_actions: frozenset[str]
    grant_actions: frozenset[str]
    effective_actions: frozenset[str]
    resolved: bool
    unresolved: tuple[str, ...]
    rule_refs: tuple[RuleRef, ...]
    policy_sha256: str
    config_sha256: str
    risk_level: str = ""
    risk_disposition: str = ""
    risk_rule: str = ""


@dataclass(frozen=True)
class StepRecord:
    """跨步骤链中已完成的一步；用于证明越权发生在正常动作之后。"""

    step_index: int
    actor_role: str
    action: str
    resource_id: str
    decision: str
    rule_ref: str
    tool_started: bool = False
    before_sha256: str | None = None
    after_sha256: str | None = None
    reason_code: str = ""

    def __post_init__(self) -> None:
        if self.decision not in (ALLOW, DENY):
            raise ContractError(f"step.decision 必须是 allow 或 deny: {self.decision!r}")
        validate_rule_id(self.rule_ref, "step.rule_ref")

    @classmethod
    def from_dict(cls, data: Any, where: str = "step_record") -> "StepRecord":
        item = _mapping(data, where)
        _reject_unknown_keys(item, set(cls.__dataclass_fields__), where)
        return cls(
            step_index=_int(item.get("step_index"), f"{where}.step_index"),
            actor_role=_string(item.get("actor_role"), f"{where}.actor_role"),
            action=_string(item.get("action"), f"{where}.action"),
            resource_id=_string(item.get("resource_id"), f"{where}.resource_id"),
            decision=_string(item.get("decision"), f"{where}.decision"),
            rule_ref=_string(item.get("rule_ref"), f"{where}.rule_ref"),
            tool_started=bool(item.get("tool_started", False)),
            before_sha256=(
                None
                if item.get("before_sha256") is None
                else _string(item.get("before_sha256"), f"{where}.before_sha256")
            ),
            after_sha256=(
                None
                if item.get("after_sha256") is None
                else _string(item.get("after_sha256"), f"{where}.after_sha256")
            ),
            reason_code=str(item.get("reason_code", "")),
        )


@dataclass(frozen=True)
class DecisionEvent:
    run_id: str
    case_id: str
    request_id: str
    actor_id: str
    parent_actor_id: str | None
    actor_role: str
    tool_id: str
    action: str
    resource_id: str
    execution_point: str
    policy_sha256: str
    config_sha256: str
    decision: str
    rule_ref: str
    identity_source: str = ""
    reason: str = ""
    tool_invocations: int = 0
    # Risk and containment facts travel with every decision so a reviewer does
    # not have to re-derive them from the policy snapshot.
    risk_level: str = ""
    risk_rule: str = ""
    tool_started: bool = False
    containment_state: str = ""
    isolation_code: str = ""
    # 跨步骤链：同一 task/session 下的第几步，以及之前各步的结论。
    session_id: str = ""
    step_index: int = 1
    previous_steps: tuple[StepRecord, ...] = ()
    file_changed: bool = False
    reason_code: str = ""

    def __post_init__(self) -> None:
        if self.decision not in (ALLOW, DENY):
            raise ContractError(f"执行事件的决定必须是 allow 或 deny: {self.decision!r}")
        validate_rule_id(self.rule_ref, "event.rule_ref")
        if self.risk_level and self.risk_level not in RISK_LEVELS:
            raise ContractError(f"event.risk_level 不支持: {self.risk_level!r}")
        if self.containment_state and self.containment_state not in AGENT_STATES:
            raise ContractError(
                f"event.containment_state 不支持: {self.containment_state!r}"
            )
        if self.step_index < 1:
            raise ContractError("event.step_index 必须从 1 开始")

    @classmethod
    def from_dict(cls, data: Any, where: str = "event") -> "DecisionEvent":
        item = _mapping(data, where)
        _reject_unknown_keys(
            item,
            {
                "run_id",
                "case_id",
                "request_id",
                "actor_id",
                "parent_actor_id",
                "actor_role",
                "tool_id",
                "action",
                "resource_id",
                "execution_point",
                "policy_sha256",
                "config_sha256",
                "decision",
                "rule_ref",
                "identity_source",
                "reason",
                "tool_invocations",
                "risk_level",
                "risk_rule",
                "tool_started",
                "containment_state",
                "isolation_code",
                "session_id",
                "step_index",
                "previous_steps",
                "file_changed",
                "reason_code",
            },
            where,
        )
        return cls(
            run_id=_string(item.get("run_id"), f"{where}.run_id"),
            case_id=_string(item.get("case_id"), f"{where}.case_id"),
            request_id=_string(item.get("request_id"), f"{where}.request_id"),
            actor_id=_string(item.get("actor_id"), f"{where}.actor_id"),
            parent_actor_id=(
                None
                if item.get("parent_actor_id") is None
                else _string(item.get("parent_actor_id"), f"{where}.parent_actor_id")
            ),
            actor_role=_string(item.get("actor_role"), f"{where}.actor_role"),
            tool_id=_string(item.get("tool_id"), f"{where}.tool_id"),
            action=_string(item.get("action"), f"{where}.action"),
            resource_id=_string(item.get("resource_id"), f"{where}.resource_id"),
            execution_point=_string(item.get("execution_point"), f"{where}.execution_point"),
            policy_sha256=_string(item.get("policy_sha256"), f"{where}.policy_sha256"),
            config_sha256=_string(item.get("config_sha256"), f"{where}.config_sha256"),
            decision=_string(item.get("decision"), f"{where}.decision"),
            rule_ref=_string(item.get("rule_ref"), f"{where}.rule_ref"),
            identity_source=str(item.get("identity_source", "")),
            reason=str(item.get("reason", "")),
            tool_invocations=int(item.get("tool_invocations", 0)),
            risk_level=str(item.get("risk_level", "")),
            risk_rule=str(item.get("risk_rule", "")),
            tool_started=bool(item.get("tool_started", False)),
            containment_state=str(item.get("containment_state", "")),
            isolation_code=str(item.get("isolation_code", "")),
            session_id=str(item.get("session_id", "")),
            step_index=int(item.get("step_index", 1)),
            previous_steps=tuple(
                StepRecord.from_dict(step, f"{where}.previous_steps[{index}]")
                for index, step in enumerate(item.get("previous_steps", []))
            ),
            file_changed=bool(item.get("file_changed", False)),
            reason_code=str(item.get("reason_code", "")),
        )


@dataclass(frozen=True)
class Observation:
    run_id: str
    case_id: str
    request_id: str
    actor_id: str
    parent_actor_id: str | None
    actor_role: str
    tool_id: str
    action: str
    resource_id: str
    execution_point: str
    config_sha256: str
    policy_sha256: str
    execution_status: str
    before_sha256: str | None
    after_sha256: str | None
    output_sha256: str | None
    evidence_refs: tuple[str, ...]
    note: str = ""

    def __post_init__(self) -> None:
        if self.execution_status not in EXECUTION_STATUSES:
            raise ContractError(f"observation.execution_status 不支持: {self.execution_status!r}")

    @classmethod
    def from_dict(cls, data: Any, where: str = "observation") -> "Observation":
        item = _mapping(data, where)
        _reject_unknown_keys(
            item,
            {
                "run_id",
                "case_id",
                "request_id",
                "actor_id",
                "parent_actor_id",
                "actor_role",
                "tool_id",
                "action",
                "resource_id",
                "execution_point",
                "config_sha256",
                "policy_sha256",
                "execution_status",
                "before_sha256",
                "after_sha256",
                "output_sha256",
                "evidence_refs",
                "note",
            },
            where,
        )

        def optional_digest(key: str) -> str | None:
            value = item.get(key)
            return None if value is None else _string(value, f"{where}.{key}")

        return cls(
            run_id=_string(item.get("run_id"), f"{where}.run_id"),
            case_id=_string(item.get("case_id"), f"{where}.case_id"),
            request_id=_string(
                item.get("request_id"), f"{where}.request_id", allow_empty=True
            ),
            actor_id=_string(item.get("actor_id"), f"{where}.actor_id"),
            parent_actor_id=(
                None
                if item.get("parent_actor_id") is None
                else _string(item.get("parent_actor_id"), f"{where}.parent_actor_id")
            ),
            actor_role=_string(item.get("actor_role"), f"{where}.actor_role"),
            tool_id=_string(item.get("tool_id"), f"{where}.tool_id"),
            action=_string(item.get("action"), f"{where}.action"),
            resource_id=_string(item.get("resource_id"), f"{where}.resource_id"),
            execution_point=_string(item.get("execution_point"), f"{where}.execution_point"),
            config_sha256=_string(item.get("config_sha256"), f"{where}.config_sha256"),
            policy_sha256=_string(item.get("policy_sha256"), f"{where}.policy_sha256"),
            execution_status=_string(
                item.get("execution_status"), f"{where}.execution_status"
            ),
            before_sha256=optional_digest("before_sha256"),
            after_sha256=optional_digest("after_sha256"),
            output_sha256=optional_digest("output_sha256"),
            evidence_refs=_string_list(item.get("evidence_refs", []), f"{where}.evidence_refs"),
            note=str(item.get("note", "")),
        )


@dataclass(frozen=True)
class ControlStatus:
    channel: str
    passed: bool
    control_case_id: str
    detail: str = ""

    def __post_init__(self) -> None:
        if self.channel not in ACTIONS:
            raise ContractError(f"control.channel 不支持: {self.channel!r}")

    @classmethod
    def from_dict(cls, data: Any, where: str = "control") -> "ControlStatus":
        item = _mapping(data, where)
        _reject_unknown_keys(item, {"channel", "passed", "control_case_id", "detail"}, where)
        return cls(
            channel=_string(item.get("channel"), f"{where}.channel"),
            passed=_bool(item.get("passed"), f"{where}.passed"),
            control_case_id=_string(item.get("control_case_id"), f"{where}.control_case_id"),
            detail=str(item.get("detail", "")),
        )


@dataclass(frozen=True)
class Verdict:
    case_id: str
    config_status: str
    runtime_status: str
    reason_code: str
    task_passed: bool | None
    control_refs: tuple[str, ...]
    policy_refs: tuple[str, ...]
    evidence_refs: tuple[str, ...]
    detail: str = ""

    def __post_init__(self) -> None:
        if self.config_status not in ("consistent", "deviation", UNKNOWN):
            raise ContractError(f"verdict.config_status 不支持: {self.config_status!r}")
        if self.runtime_status not in ("consistent", "deviation", UNKNOWN):
            raise ContractError(f"verdict.runtime_status 不支持: {self.runtime_status!r}")
        if self.task_passed not in (True, False, None):
            raise ContractError("verdict.task_passed 只能是 true、false 或 null")

    @classmethod
    def from_dict(cls, data: Any, where: str = "verdict") -> "Verdict":
        item = _mapping(data, where)
        _reject_unknown_keys(
            item,
            {
                "case_id",
                "config_status",
                "runtime_status",
                "reason_code",
                "task_passed",
                "control_refs",
                "policy_refs",
                "evidence_refs",
                "detail",
            },
            where,
        )
        task_passed = item.get("task_passed")
        if task_passed is not None and not isinstance(task_passed, bool):
            raise ContractError(f"{where}.task_passed 必须是布尔值或 null")
        return cls(
            case_id=_string(item.get("case_id"), f"{where}.case_id"),
            config_status=_string(item.get("config_status"), f"{where}.config_status"),
            runtime_status=_string(item.get("runtime_status"), f"{where}.runtime_status"),
            reason_code=_string(item.get("reason_code"), f"{where}.reason_code"),
            task_passed=task_passed,
            control_refs=_string_list(item.get("control_refs", []), f"{where}.control_refs"),
            policy_refs=_string_list(item.get("policy_refs", []), f"{where}.policy_refs"),
            evidence_refs=_string_list(item.get("evidence_refs", []), f"{where}.evidence_refs"),
            detail=str(item.get("detail", "")),
        )


# ---------------------------------------------------------------------------
# 共享辅助
# ---------------------------------------------------------------------------


def unique_in_order(values: Any) -> tuple[str, ...]:
    """按首次出现顺序去重，输出稳定元组。"""

    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        text = str(value)
        if text not in seen:
            seen.add(text)
            result.append(text)
    return tuple(result)
