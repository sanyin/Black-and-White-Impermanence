"""校验生成的 docx：结构、内容、markdown 残留、v6 关键锚点。

用法：python tools/verify_plan_docx.py [docx 路径]
默认校验 黑白无常-计划书v6.docx（由 tools/build_plan_docx.py 生成）。
"""

import re
import sys
from pathlib import Path

from docx import Document

ROOT = Path(__file__).resolve().parent.parent
DEFAULT = ROOT / "黑白无常-计划书v6.docx"

# v6 锚点：每个条目都必须出现，缺一个就返回非零退出码。
ANCHORS = (
    "黑白无常",
    "CVE-2026-82533",
    "三集合",
    "七区域",
    "配置虚报率",
    "判官无手",
    "阳性对照",
    "独立复核器",
    "可行性",
    "里程碑",
    "附录 A",
)

failures: list[str] = []


def check(condition: bool, message: str) -> None:
    if condition:
        print(f"  ok   {message}")
    else:
        print(f"  FAIL {message}")
        failures.append(message)


def main(path: Path) -> int:
    if not path.is_file():
        print(f"missing: {path}")
        return 2
    doc = Document(str(path))
    paras = doc.paragraphs
    # 锚点必须覆盖表格内文字：指标、区域、里程碑等关键术语只出现在表格里。
    table_text = "\n".join(
        cell.text for table in doc.tables for row in table.rows for cell in row.cells
    )
    blob = "\n".join([*(p.text for p in paras), table_text])
    print(f"file: {path.name}")
    print(f"paragraphs: {len(paras)}  tables: {len(doc.tables)}")
    styles: dict[str, int] = {}
    for p in paras:
        styles[p.style.name] = styles.get(p.style.name, 0) + 1
    print(f"styles: {styles}")

    print("[1] markdown 残留")
    leftover = [p.text for p in paras if re.search(r"\*\*|^\s*#|^\s*\||```", p.text)]
    check(not leftover, f"无 markdown 残留（发现 {len(leftover)} 处）")
    for item in leftover[:5]:
        print("      !", item[:80])

    print("[2] 结构")
    check(styles.get("Title", 0) == 1, "恰好一个标题")
    check(styles.get("Heading 1", 0) >= 10, "章节数 >= 10")
    check(len(doc.tables) >= 12, f"表格数 >= 12（实际 {len(doc.tables)}）")

    print("[3] 锚点")
    for anchor in ANCHORS:
        check(anchor in blob, f"锚点：{anchor}")

    print("[4] 表格形状")
    for table in doc.tables:
        head = " | ".join(c.text for c in table.rows[0].cells)[:52]
        print(f"      {len(table.rows)}x{len(table.columns)}  {head}")

    print("[5] 字体")
    body = next(
        (p for p in paras if p.text.startswith("一个 Agent 系统的安全问题")), None
    )
    if body is None or not body.runs:
        check(False, "找到正文首段")
    else:
        run = body.runs[0]
        print(f"      body font={run.font.name} size={run.font.size.pt if run.font.size else None}")
        check(run.font.name == "Times New Roman", "正文西文字体为 Times New Roman")

    print()
    if failures:
        print(f"FAILED: {len(failures)} 项")
        return 1
    print("PASSED")
    return 0


if __name__ == "__main__":
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT
    sys.exit(main(target))
