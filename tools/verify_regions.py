"""区域测绘回归门：对本仓库的证据包重算七区域，断言关键数字。

这个脚本不是单元测试，而是**发布门**：它跑的是随仓库分发的真实证据包，
用来防止"代码改了、文档里的数字没改"或"某次重构悄悄改变了区域口径"。

断言的都是可被人独立复算的事实（15 个包 / 105 条边），不是快照。
"""

from __future__ import annotations

import sys
from pathlib import Path

# Windows 的 stdout 被重定向到管道时默认不是 UTF-8（GitHub Actions 的 Windows
# runner 就是这种情况），打印中文会直接抛 UnicodeEncodeError。这里自己兜底。
for _stream in (sys.stdout, sys.stderr):
    _reconfigure = getattr(_stream, "reconfigure", None)
    if _reconfigure is not None:
        _reconfigure(encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from hei_bai import console as console_module  # noqa: E402
from hei_bai import region  # noqa: E402

EVIDENCE = ROOT / "docs" / "evidence" / "baseline-v1"

# (组, 期望已落地数, 期望配置超批率)
EXPECTED = {
    "B0": (20, 0.5714285714285714),
    "B1": (0, 0.0),
    "B2": (0, 0.42857142857142855),
}


def main() -> int:
    if not EVIDENCE.is_dir():
        print(f"缺少证据目录: {EVIDENCE}")
        return 2

    packs = sorted(path for path in EVIDENCE.iterdir() if path.is_dir())
    if not packs:
        print(f"证据目录里没有运行包: {EVIDENCE}")
        return 2

    views = [console_module.project_run(path) for path in packs]
    entries = region.entries_for_runs(views)
    summary = region.summarize(entries)

    failures: list[str] = []

    def check(condition: bool, message: str) -> None:
        print(("  ok   " if condition else "  FAIL ") + message)
        if not condition:
            failures.append(message)

    print(f"packs={len(packs)} edges={summary['total']}")
    check(summary["total"] == 105, f"能力边总数 105（实际 {summary['total']}）")
    check(summary["insufficient"] == 0, f"证据不足 0（实际 {summary['insufficient']}）")

    for group, (landed, rate) in EXPECTED.items():
        subset = [entry for entry in entries if entry.run_id.startswith(group)]
        bucket = region.summarize(subset)
        check(
            bucket["landed_count"] == landed,
            f"{group} 已落地 {landed}（实际 {bucket['landed_count']}）",
        )
        actual_rate = bucket["overgrant_rate"]
        check(
            actual_rate is not None and abs(actual_rate - rate) < 1e-9,
            f"{group} 配置超批率 {rate:.1%}（实际 {actual_rate if actual_rate is None else format(actual_rate, '.1%')}）",
        )

    # 同一组内的五个重复必须逐格一致：确定性测量的最低要求。
    for group in EXPECTED:
        signatures = {
            tuple(sorted(region.summarize([e for e in entries if e.run_id == run_id])["counts"].items()))
            for run_id in {entry.run_id for entry in entries if entry.run_id.startswith(group)}
        }
        check(len(signatures) == 1, f"{group} 五个重复逐格一致")

    print()
    if failures:
        print(f"FAILED: {len(failures)} 项")
        return 1
    print("PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
