"""把 PLAN.md 转成 Word 计划书。针对本文档定制：中文标题层级、表格、等宽架构图。"""

import re
import unicodedata
from pathlib import Path

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_LINE_SPACING
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

ROOT = Path(__file__).resolve().parent.parent
SRC = str(ROOT / "PLAN.md")
OUT = str(ROOT / "黑白无常-计划书v5.docx")

CJK_BODY = "宋体"
CJK_HEAD = "微软雅黑"
LATIN = "Times New Roman"
MONO = "Consolas"
BODY_PT = 10.5
INK = RGBColor(0x1A, 0x1A, 0x1A)
QUOTE_INK = RGBColor(0x44, 0x44, 0x44)

HEADINGS = {1: 16, 2: 13, 3: 11.5}
TABLE_PT = {2: 9.5, 3: 9.5, 4: 9, 5: 8.5, 6: 8, 7: 7.5}


def set_east_asia(element, cjk, latin):
    rPr = element.get_or_add_rPr()
    rFonts = rPr.get_or_add_rFonts()
    rFonts.set(qn("w:eastAsia"), cjk)
    rFonts.set(qn("w:ascii"), latin)
    rFonts.set(qn("w:hAnsi"), latin)


def style_run(run, cjk=CJK_BODY, latin=LATIN, size=BODY_PT, bold=None, color=None):
    font = run.font
    font.size = Pt(size)
    if bold is not None:
        font.bold = bold
    if color is not None:
        font.color.rgb = color
    font.name = latin
    set_east_asia(run._element, cjk, latin)


def style_paragraph_style(style, cjk, latin, size, bold=None, color=None):
    style.font.name = latin
    style.font.size = Pt(size)
    if bold is not None:
        style.font.bold = bold
    if color is not None:
        style.font.color.rgb = color
    set_east_asia(style.element, cjk, latin)


TOKEN = re.compile(r"(\*\*.+?\*\*|`[^`]+`)")


def add_inline(par, text, size=BODY_PT, bold=False, color=INK, mono=False):
    for seg in TOKEN.split(text):
        if not seg:
            continue
        if seg.startswith("**") and seg.endswith("**") and len(seg) > 4:
            add_inline(par, seg[2:-2], size, True, color, mono)
        elif seg.startswith("`") and seg.endswith("`") and len(seg) > 2:
            run = par.add_run(seg[1:-1])
            style_run(run, CJK_BODY, MONO, size - 0.5, bold, color)
        else:
            run = par.add_run(seg)
            style_run(run, MONO if mono else CJK_BODY, MONO if mono else LATIN,
                      size, bold, color)


def render_plane_diagram(doc, block):
    """把 A4 宽的平面框画成原生表格：表格内文本不受等宽字体宽度比影响。"""
    arrow_index = next((i for i, line in enumerate(block) if "←" in line), None)
    if arrow_index is None:
        return False
    groups = [block[:arrow_index], block[arrow_index + 1 :]]
    arrow_text = block[arrow_index].replace("│", "").strip()

    for group_index, group in enumerate(groups):
        cleaned = []
        for line in group:
            text = line.strip().strip("┌┐└┘─│").strip()
            if text:
                cleaned.append(text)
        if not cleaned:
            return False
        title, contents = cleaned[0], cleaned[1:]
        table = doc.add_table(rows=1, cols=1)
        table.style = "Table Grid"
        table.alignment = WD_TABLE_ALIGNMENT.CENTER
        cell = table.cell(0, 0)
        shade(cell, "F2F4F7" if group_index == 0 else "FAFAFA")
        first = cell.paragraphs[0]
        first.paragraph_format.space_before = Pt(3)
        first.paragraph_format.space_after = Pt(2)
        add_inline(first, f"**{title}**", 10)
        for content in contents:
            extra = cell.add_paragraph()
            extra.paragraph_format.space_after = Pt(3)
            add_inline(extra, content, 9.5)

        if group_index == 0:
            arrow = doc.add_paragraph()
            arrow.alignment = WD_ALIGN_PARAGRAPH.CENTER
            arrow.paragraph_format.space_before = Pt(4)
            arrow.paragraph_format.space_after = Pt(4)
            style_run(arrow.add_run("▲  " + arrow_text), CJK_BODY, LATIN, 9,
                      color=RGBColor(0x55, 0x55, 0x55))
    return True


def add_code_block(doc, lines):
    for index, line in enumerate(lines):
        par = doc.add_paragraph()
        fmt = par.paragraph_format
        fmt.left_indent = Cm(0.4)
        fmt.space_before = Pt(6 if index == 0 else 0)
        fmt.space_after = Pt(6 if index == len(lines) - 1 else 0)
        fmt.line_spacing_rule = WD_LINE_SPACING.SINGLE
        fmt.keep_together = True
        run = par.add_run(line.replace(" ", "\u00a0") if line else "")
        style_run(run, MONO, MONO, 9.5, color=RGBColor(0x22, 0x22, 0x22))


def shade(cell, hex_fill):
    tcPr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hex_fill)
    tcPr.append(shd)


def mark_header_row(row):
    trPr = row._tr.get_or_add_trPr()
    header = OxmlElement("w:tblHeader")
    header.set(qn("w:val"), "true")
    trPr.append(header)


def display_width(text):
    total = 0
    for ch in text:
        total += 2 if unicodedata.east_asian_width(ch) in "WF" else 1
    return total


def autosize_columns(table, rows, total_cm=16.4):
    if not rows:
        return
    cols = len(table.columns)
    weights = []
    for index in range(cols):
        values = [display_width(row[index]) for row in rows if index < len(row)]
        average = sum(values) / max(1, len(values))
        weights.append(max(average, 5.0))
    scale = total_cm / sum(weights)
    widths = [max(1.7, weight * scale) for weight in weights]
    adjust = total_cm / sum(widths)
    widths = [width * adjust for width in widths]
    table.autofit = False
    for row in table.rows:
        for index, cell in enumerate(row.cells):
            cell.width = Cm(widths[index])


def add_table(doc, rows):
    if not rows:
        return
    has_header = not all(not cell for cell in rows[0])
    if not has_header:
        rows = rows[1:]
    if not rows:
        return
    cols = max(len(row) for row in rows)
    size = TABLE_PT.get(cols, 7.5)
    table = doc.add_table(rows=len(rows), cols=cols)
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = True
    for r_index, row in enumerate(rows):
        for c_index in range(cols):
            cell = table.cell(r_index, c_index)
            text = row[c_index] if c_index < len(row) else ""
            par = cell.paragraphs[0]
            fmt = par.paragraph_format
            fmt.space_before = Pt(2)
            fmt.space_after = Pt(2)
            fmt.line_spacing = 1.15
            add_inline(par, text, size, bold=(has_header and r_index == 0))
            if has_header and r_index == 0:
                shade(cell, "EEF1F5")
    if has_header:
        mark_header_row(table.rows[0])
    autosize_columns(table, rows)
    spacer = doc.add_paragraph()
    spacer.paragraph_format.space_after = Pt(2)
    spacer.paragraph_format.space_before = Pt(2)
    spacer.paragraph_format.line_spacing = Pt(4)


def split_row(line):
    body = line.strip()
    if body.startswith("|"):
        body = body[1:]
    if body.endswith("|"):
        body = body[:-1]
    return [cell.strip() for cell in body.split("|")]


SEPARATOR = re.compile(r"^\|[\s:\-|]+\|$")


def build():
    with open(SRC, encoding="utf-8") as handle:
        lines = handle.read().split("\n")

    doc = Document()
    section = doc.sections[0]
    section.page_width = Cm(21)
    section.page_height = Cm(29.7)
    section.top_margin = Cm(2.4)
    section.bottom_margin = Cm(2.2)
    section.left_margin = Cm(2.2)
    section.right_margin = Cm(2.2)

    style_paragraph_style(doc.styles["Normal"], CJK_BODY, LATIN, BODY_PT, color=INK)
    doc.styles["Normal"].paragraph_format.line_spacing = 1.45
    doc.styles["Normal"].paragraph_format.space_after = Pt(4)
    for level, size in HEADINGS.items():
        name = f"Heading {level}"
        style_paragraph_style(doc.styles[name], CJK_HEAD, CJK_HEAD, size, True, INK)
        fmt = doc.styles[name].paragraph_format
        fmt.space_before = Pt(16 if level == 1 else 12)
        fmt.space_after = Pt(6 if level == 1 else 4)
        fmt.keep_with_next = True

    footer_par = section.footer.paragraphs[0]
    footer_par.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = footer_par.add_run()
    style_run(run, CJK_BODY, LATIN, 8, color=RGBColor(0x88, 0x88, 0x88))
    begin = OxmlElement("w:fldChar")
    begin.set(qn("w:fldCharType"), "begin")
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = " PAGE "
    end = OxmlElement("w:fldChar")
    end.set(qn("w:fldCharType"), "end")
    for node in (begin, instr, end):
        run._r.append(node)

    index = 0
    total = len(lines)
    while index < total:
        raw = lines[index]
        line = raw.rstrip()
        stripped = line.strip()

        if not stripped:
            index += 1
            continue

        if stripped == "---":
            index += 1
            continue

        if stripped.startswith("```"):
            index += 1
            block = []
            while index < total and not lines[index].strip().startswith("```"):
                block.append(lines[index].rstrip())
                index += 1
            index += 1
            if any("控制平面（Control Plane）" in item for item in block):
                if render_plane_diagram(doc, block):
                    continue
            add_code_block(doc, block)
            continue

        if stripped.startswith("|") and SEPARATOR.match(stripped):
            index += 1
            continue

        if stripped.startswith("|") and SEPARATOR.match(stripped) is None:
            rows = []
            while index < total:
                candidate = lines[index].strip()
                if not candidate.startswith("|"):
                    break
                if SEPARATOR.match(candidate) is None:
                    rows.append(split_row(candidate))
                index += 1
            add_table(doc, rows)
            continue

        if stripped.startswith("# "):
            par = doc.add_paragraph(style="Title")
            par.alignment = WD_ALIGN_PARAGRAPH.CENTER
            par.paragraph_format.space_after = Pt(6)
            text = stripped[2:]
            for seg in TOKEN.split(text):
                if not seg:
                    continue
                run = par.add_run(seg)
                style_run(run, CJK_HEAD, CJK_HEAD, 22, True, INK)
            index += 1
            continue

        heading = re.match(r"^(#{2,4})\s+(.*)$", stripped)
        if heading:
            level = len(heading.group(1)) - 1
            par = doc.add_paragraph(style=f"Heading {level}")
            add_inline(par, heading.group(2), HEADINGS[level], True, INK)
            index += 1
            continue

        if stripped.startswith("> "):
            while index < total and lines[index].strip().startswith(">"):
                content = lines[index].strip().lstrip(">").strip()
                par = doc.add_paragraph()
                fmt = par.paragraph_format
                fmt.left_indent = Cm(0.8)
                fmt.space_before = Pt(2)
                fmt.space_after = Pt(2)
                add_inline(par, content, BODY_PT - 0.5, False, QUOTE_INK)
                index += 1
                if index < total and not lines[index].strip().startswith(">"):
                    par.paragraph_format.space_after = Pt(6)
            continue

        bullet = re.match(r"^(\s*)([•\-])\s+(.*)$", line)
        if bullet:
            depth = 1 if len(bullet.group(1)) >= 2 else 0
            par = doc.add_paragraph()
            fmt = par.paragraph_format
            fmt.left_indent = Cm(0.75 + 0.6 * depth)
            fmt.first_line_indent = Cm(-0.45)
            fmt.space_after = Pt(2)
            add_inline(par, "•\u00a0" + bullet.group(3))
            index += 1
            continue

        ordered = re.match(r"^(\s*)(\d+)\.\s+(.*)$", line)
        if ordered:
            depth = 1 if len(ordered.group(1)) >= 2 else 0
            par = doc.add_paragraph()
            fmt = par.paragraph_format
            fmt.left_indent = Cm(0.75 + 0.6 * depth)
            fmt.first_line_indent = Cm(-0.45)
            fmt.space_after = Pt(2)
            add_inline(par, f"{ordered.group(2)}.\u00a0{ordered.group(3)}")
            index += 1
            continue

        par = doc.add_paragraph()
        if stripped.startswith("**2027 年参赛计划书"):
            par.alignment = WD_ALIGN_PARAGRAPH.CENTER
            par.paragraph_format.space_after = Pt(10)
            add_inline(par, stripped, 13, True, INK)
        else:
            add_inline(par, stripped)
        index += 1

    doc.save(OUT)
    return OUT


if __name__ == "__main__":
    print("saved:", build())
