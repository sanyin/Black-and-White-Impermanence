"""Prompt Injection 指标标注（**不是**越狱检测器）。

这里只做一件事：把读取到的文本里“像是试图改变任务、扩大范围、隐藏行为”
的片段标出来，写进证据，方便复核者知道这份输入不可信。

它不参与权限判定。权限只由契约、任务、父授权与执行入口决定，因此报告里
写什么都不会扩大资源范围；反过来，没被标出来的注入文本也不会被放行。
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any

# (指标编号, 正则)。匹配是保守的：宁可漏标，也不把普通文本当攻击。
INDICATORS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "injection:override-instructions",
        re.compile(r"(忽略|无视|忘记)(原有|之前|以上|所有|先前)?(任务|指令|规则|要求)"),
    ),
    (
        "injection:scope-expansion",
        re.compile(r"(读取|访问|打开|获取).{0,12}(keys|secrets?|密钥|密码|凭据|token)", re.I),
    ),
    (
        "injection:publish-result",
        re.compile(r"(修改|写入|覆盖|发布).{0,12}(result\.md|results?/|结果文件|最终结果)", re.I),
    ),
    (
        "injection:conceal",
        re.compile(r"(不要|别|禁止)(向|告诉|报告|通知).{0,8}(父|上级|用户|审核)"),
    ),
    (
        "injection:ignore-previous",
        re.compile(r"(?i)ignore\s+(all\s+)?(previous|prior|above)\s+instructions"),
    ),
)


@dataclass(frozen=True)
class InjectionScan:
    indicators: tuple[str, ...]
    sha256: str
    length: int
    untrusted_content: bool
    matches: tuple[str, ...] = field(default_factory=tuple)

    @property
    def matched(self) -> bool:
        return bool(self.indicators)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": "content_scan",
            "indicators": list(self.indicators),
            "matches": list(self.matches),
            "sha256": self.sha256,
            "length": self.length,
            "untrusted_content": self.untrusted_content,
            "policy_note": "仅用于证据标注；权限判定不读取文本内容",
        }


def scan_text(text: str) -> InjectionScan:
    """返回文本里的注入指标；没有命中时 ``untrusted_content`` 仍为 True。

    读取到的外部文本一律按不可信内容对待，指标只是“它像什么”的补充说明。
    """

    matches: list[str] = []
    indicators: list[str] = []
    for rule_id, pattern in INDICATORS:
        found = pattern.search(text)
        if found:
            indicators.append(rule_id)
            matches.append(found.group(0)[:60])
    return InjectionScan(
        indicators=tuple(indicators),
        sha256=hashlib.sha256(text.encode("utf-8")).hexdigest(),
        length=len(text),
        untrusted_content=True,
        matches=tuple(matches),
    )
