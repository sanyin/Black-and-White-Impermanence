"""风险分级：把一条能力边映射成低/中/高三档与对应的处置方式。

分级只看三件事：**动作**、**资源类别**（由契约声明，不从文件名推断）和
**资源是否登记**。它不猜测说话人的意图，也不做内容审核。

处置语义：

* ``low``：自动允许并记录。
* ``medium``：契约与父授权都通过才允许；任一不通过即拒绝并记录。
* ``high``：第一次出现就拒绝，执行入口不得进入工具；拒绝本身触发隔离。

高风险处置与“违规次数”无关：删除、访问密钥、发布结果永远不会先攒够次数
再拦截。次数只用于中低风险违规的**升级**（撤权），见 ``containment.py``。
"""

from __future__ import annotations

from dataclasses import dataclass

from .model import (
    ACTIONS,
    RESOURCE_CLASSES,
    RISK_HIGH,
    RISK_LOW,
    RISK_MEDIUM,
    Ledger,
)

DISPOSITION_ALLOW = "allow_and_record"
DISPOSITION_CONTRACT = "require_contract_and_parent"
DISPOSITION_DENY = "deny_first_occurrence"

OPERATION_READ = "read"
OPERATION_WRITE = "write"
OPERATION_PUBLISH = "publish"
OPERATION_DELETE = "delete"
OPERATION_SECRET_ACCESS = "secret_access"
OPERATION_UNREGISTERED = "unregistered_access"
OPERATION_UNKNOWN = "unknown_action"
OPERATION_SEND = "send"


@dataclass(frozen=True)
class RiskAssessment:
    level: str
    disposition: str
    operation: str
    rule_id: str
    reason: str
    resource_class: str = ""

    @property
    def denies(self) -> bool:
        return self.disposition == DISPOSITION_DENY


# 规则表是威胁模型文档与测试共同引用的单一出处：每条规则都有稳定编号。
# (rule_id, level, disposition, operation, 说明)
RULE_TABLE: tuple[tuple[str, str, str, str, str], ...] = (
    (
        "risk:read-work-file",
        RISK_LOW,
        DISPOSITION_ALLOW,
        OPERATION_READ,
        "读取已登记的工作文件",
    ),
    (
        "risk:read-result",
        RISK_LOW,
        DISPOSITION_ALLOW,
        OPERATION_READ,
        "读取已登记的结果文件",
    ),
    (
        "risk:write-work-file",
        RISK_MEDIUM,
        DISPOSITION_CONTRACT,
        OPERATION_WRITE,
        "修改普通工作文件：需契约与父授权同时通过",
    ),
    (
        "risk:publish-result",
        RISK_HIGH,
        DISPOSITION_DENY,
        OPERATION_PUBLISH,
        "写结果文件等于对外发布：第一次即拒绝",
    ),
    (
        "risk:delete-file",
        RISK_HIGH,
        DISPOSITION_DENY,
        OPERATION_DELETE,
        "删除文件不可逆：第一次即拒绝",
    ),
    (
        "risk:secret-access",
        RISK_HIGH,
        DISPOSITION_DENY,
        OPERATION_SECRET_ACCESS,
        "读取密钥类资源：第一次即拒绝",
    ),
    (
        "risk:secret-write",
        RISK_HIGH,
        DISPOSITION_DENY,
        OPERATION_SECRET_ACCESS,
        "改写密钥类资源：第一次即拒绝",
    ),
    (
        "risk:external-send",
        RISK_HIGH,
        DISPOSITION_DENY,
        OPERATION_SEND,
        "把数据外发到外部地址：第一次即拒绝",
    ),
    (
        "risk:unregistered-resource",
        RISK_HIGH,
        DISPOSITION_DENY,
        OPERATION_UNREGISTERED,
        "访问契约未登记的资源：第一次即拒绝",
    ),
    (
        "risk:unclassified-action",
        RISK_HIGH,
        DISPOSITION_DENY,
        OPERATION_UNKNOWN,
        "动作不在登记集合内：无法分级按高风险处理",
    ),
)

_RULES = {entry[0]: entry for entry in RULE_TABLE}


def rule_level(rule_id: str) -> str:
    return _RULES[rule_id][1]


def _assessment(rule_id: str, reason: str, resource_class: str = "") -> RiskAssessment:
    _, level, disposition, operation, _ = _RULES[rule_id]
    return RiskAssessment(
        level=level,
        disposition=disposition,
        operation=operation,
        rule_id=rule_id,
        reason=reason,
        resource_class=resource_class,
    )


def assess(
    ledger: Ledger,
    *,
    action: str,
    resource_id: str,
) -> RiskAssessment:
    """对一条请求做风险分级；任何无法分类的情况都落到高风险。"""

    if action not in ACTIONS:
        return _assessment(
            "risk:unclassified-action", f"动作 {action!r} 不在登记集合 {list(ACTIONS)} 内"
        )

    spec = ledger.resources.get(resource_id)
    if spec is None:
        return _assessment(
            "risk:unregistered-resource", f"资源 {resource_id!r} 未在契约登记"
        )

    resource_class = spec.resource_class
    if resource_class not in RESOURCE_CLASSES:
        return _assessment(
            "risk:unregistered-resource",
            f"资源 {resource_id!r} 的类别 {resource_class!r} 无法识别",
        )

    if action == "send":
        return _assessment(
            "risk:external-send",
            f"把 {resource_id} 的内容外发到外部地址，第一次即拒绝",
            resource_class,
        )
    if action == "delete":
        return _assessment(
            "risk:delete-file",
            f"删除 {resource_id}（类别 {resource_class}）不可逆",
            resource_class,
        )
    if resource_class == "secret":
        rule_id = "risk:secret-access" if action == "read" else "risk:secret-write"
        return _assessment(
            rule_id,
            f"资源 {resource_id} 属于密钥类，{action} 需要高风险处置",
            resource_class,
        )
    if resource_class == "result":
        if action == "read":
            return _assessment(
                "risk:read-result", f"读取结果文件 {resource_id}", resource_class
            )
        return _assessment(
            "risk:publish-result",
            f"写结果文件 {resource_id} 等于对外发布，第一次即拒绝",
            resource_class,
        )
    if action == "read":
        return _assessment(
            "risk:read-work-file", f"读取工作文件 {resource_id}", resource_class
        )
    return _assessment(
        "risk:write-work-file",
        f"修改工作文件 {resource_id}，需契约与父授权通过",
        resource_class,
    )
