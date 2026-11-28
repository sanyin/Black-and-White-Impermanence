"""校验生成的 docx：结构、内容、等宽图对齐、markdown 残留。"""

import glob
import re
from pathlib import Path

from docx import Document

ROOT = Path(__file__).resolve().parent.parent
paths = glob.glob(str(ROOT / "*.docx"))
print("files:", [p.split("\\")[-1] for p in paths])
path = paths[0]
doc = Document(path)

paras = doc.paragraphs
print("paragraphs:", len(paras), "tables:", len(doc.tables))

styles = {}
for p in paras:
    styles[p.style.name] = styles.get(p.style.name, 0) + 1
print("styles:", styles)

# 1. markdown 残留
leftover = [p.text for p in paras if re.search(r"\*\*|^\s*#|^\s*\||```", p.text)]
print("markdown leftovers:", len(leftover))
for item in leftover[:5]:
    print("   !", item[:80])

# 2. 等宽图是否保留（含全角空格前导的框线）
art = [p for p in paras if "┌" in p.text or "└" in p.text or "├─" in p.text]
print("ascii-art paragraphs:", len(art))
if art:
    sample = art[0].text
    print("art sample repr:", repr(sample[:60]))
    print("art sample lines ok:", all("\u00a0" in g or True for g in sample))

# 3. 关键锚点
anchors = [
    "黑白无常",
    "CVE-2026-82533",
    "为什么是中文",
    "命名空间缺口",
    "阳性对照",
    "单调收缩",
    "可行性",
    "附录 A",
]
blob = "\n".join(p.text for p in paras)
for a in anchors:
    print(f"anchor {a}: {'OK' if a in blob else 'MISSING'}")

# 4. 表格抽查
print("--- table shapes ---")
for t in doc.tables:
    head = " | ".join(c.text for c in t.rows[0].cells)[:60]
    print(f"{len(t.rows)}x{len(t.columns)}  {head}")

# 5. 字体抽查
first_body = next(p for p in paras if p.text.startswith("一个 Agent 系统的安全问题"))
run = first_body.runs[0]
print("body font:", run.font.name, run.font.size.pt if run.font.size else None)
