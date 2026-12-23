"""Makes the Word edition: Brigalow's styles, cover, contents, headers and embedded fonts."""
import copy
import io
import pathlib
import re
import subprocess
import uuid
import zipfile

from docx import Document
from docx.enum.style import WD_STYLE_TYPE
from docx.enum.text import WD_BREAK, WD_LINE_SPACING, WD_TAB_ALIGNMENT, WD_TAB_LEADER
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn
from docx.shared import Cm, Emu, Mm, Pt, RGBColor

INK, MUTED, ORANGE, BRIGHT, RULE, PAPER = "0D111B", "515B6B", "C4570A", "EB6C0F", "D5DBE3", "F5F7FA"
SANS, MONO = "IBM Plex Sans", "IBM Plex Mono"
CALLOUTS = {"Note": ("E8F3FA", "2F8FC7"), "Good": ("E6F4EA", "2C7A46"), "Warning": ("FFF4D6", "D08700"), "Danger": ("FBE9E7", "B3261E"), "Say": (PAPER, BRIGHT)}
WIDTH = Mm(174)


def rgb(value):
    return RGBColor.from_string(value)


def set_font(style, name=SANS, size=None, bold=None, colour=None, italic=None):
    f = style.font
    f.name = name
    fonts = style.element.get_or_add_rPr().get_or_add_rFonts()
    for key in list(fonts.attrib):
        if "Theme" in key:
            del fonts.attrib[key]
    for key in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
        fonts.set(qn(key), name)
    if size:
        f.size = Pt(size)
    if bold is not None:
        f.bold = bold
    if italic is not None:
        f.italic = italic
    if colour:
        f.color.rgb = rgb(colour)


def shade(parent, fill):
    for old in parent.findall(qn("w:shd")):
        parent.remove(old)
    parent.append(parse_xml(f'<w:shd {nsdecls("w")} w:val="clear" w:color="auto" w:fill="{fill}"/>'))


def borders(ppr, **sides):
    box = parse_xml(f'<w:pBdr {nsdecls("w")}/>')
    for side in ("top", "left", "bottom", "right"):
        if side in sides:
            size, space, colour = sides[side]
            box.append(parse_xml(f'<w:{side} {nsdecls("w")} w:val="single" w:sz="{size}" w:space="{space}" w:color="{colour}"/>'))
    ppr.insert_element_before(box, "w:shd", "w:tabs", "w:suppressAutoHyphens", "w:spacing", "w:ind", "w:jc", "w:outlineLvl")


def paragraph(style, before=0, after=6, line=None, keep=False, left=None):
    f = style.paragraph_format
    f.space_before, f.space_after, f.keep_with_next = Pt(before), Pt(after), keep
    if line:
        f.line_spacing = line
    if left is not None:
        f.left_indent = left


def get_style(doc, name, kind=WD_STYLE_TYPE.PARAGRAPH, base="Normal"):
    try:
        return doc.styles[name]
    except KeyError:
        style = doc.styles.add_style(name, kind)
        if base:
            style.base_style = doc.styles[base]
        return style


def reference(path):
    """The styles pandoc writes with."""
    data = subprocess.run(["pandoc", "--print-default-data-file", "reference.docx"], capture_output=True, check=True).stdout
    doc = Document(io.BytesIO(data))
    # Pandoc shrinks pictures to fit this page.
    section = doc.sections[0]
    section.page_width, section.page_height, section.left_margin, section.right_margin = Mm(210), Mm(297), Mm(18), Mm(18)
    set_font(doc.styles["Normal"], size=10, colour=INK)
    paragraph(doc.styles["Normal"], 0, 6, 1.18)
    for name in ("Body Text", "First Paragraph", "Compact"):
        set_font(get_style(doc, name), size=10 if name != "Compact" else 9.5, colour=INK)
        paragraph(doc.styles[name], 0, 6 if name != "Compact" else 2, 1.18)
    for level, size, before, after in ((1, 23, 0, 12), (2, 14, 18, 6), (3, 11.5, 13, 4), (4, 10, 9, 3)):
        style = doc.styles[f"Heading {level}"]
        set_font(style, size=size, bold=True, colour=INK if level < 4 else MUTED, italic=False)
        paragraph(style, before, after, 1.1, True)
        if level == 1:
            style.paragraph_format.page_break_before = True
            borders(style.element.get_or_add_pPr(), bottom=(18, 8, BRIGHT))
    for name in ("Table Caption", "Image Caption", "Caption"):
        set_font(get_style(doc, name), size=8.5, colour=MUTED, italic=False)
        paragraph(doc.styles[name], 3, 10 if name == "Image Caption" else 4, keep=name == "Table Caption")
    set_font(get_style(doc, "Captioned Figure"), size=10)
    paragraph(doc.styles["Captioned Figure"], 6, 2, keep=True)
    lead = get_style(doc, "Lead", base="Body Text")
    set_font(lead, size=10, colour=INK)
    paragraph(lead, 0, 6, 1.18, keep=True)
    code = get_style(doc, "Source Code")
    set_font(code, MONO, 8, colour="EEF2F7")
    paragraph(code, 4, 10, 1.15, left=Mm(3.4))
    code.paragraph_format.keep_together = True
    code.paragraph_format.right_indent = Mm(3.4)
    ppr = code.element.get_or_add_pPr()
    shade(ppr, INK)
    borders(ppr, top=(24, 4, INK), left=(24, 6, INK), bottom=(24, 4, INK), right=(24, 6, INK))
    verbatim = get_style(doc, "Verbatim Char", WD_STYLE_TYPE.CHARACTER, None)
    set_font(verbatim, MONO, 8.8)
    set_font(doc.styles["Hyperlink"], colour="1F77A8")
    doc.styles["Hyperlink"].font.underline = False
    for name, (fill, line) in CALLOUTS.items():
        style = get_style(doc, name)
        set_font(style, size=11 if name == "Say" else 10, colour=INK)
        paragraph(style, 0, 0, 1.2, left=Mm(4))
        style.paragraph_format.right_indent = Mm(2)
        ppr = style.element.get_or_add_pPr()
        shade(ppr, fill)
        borders(ppr, top=(24, 3, fill), left=(36, 8, line), bottom=(24, 3, fill), right=(24, 3, fill))
    for name, size, colour, before, after in (("Front Heading", 15, INK, 16, 6), ("Contents Heading", 23, INK, 0, 12)):
        style = get_style(doc, name)
        set_font(style, size=size, bold=True, colour=colour)
        paragraph(style, before, after, 1.1, True)
    borders(doc.styles["Contents Heading"].element.get_or_add_pPr(), bottom=(18, 8, BRIGHT))
    for level in (1, 2):
        style = get_style(doc, f"TOC {level}")
        set_font(style, size=10.5 if level == 1 else 9, bold=level == 1, colour=INK)
        paragraph(style, 5 if level == 1 else 0, 1, 1.05, left=Mm(0 if level == 1 else 9))
        style.paragraph_format.tab_stops.add_tab_stop(WIDTH, WD_TAB_ALIGNMENT.RIGHT, WD_TAB_LEADER.DOTS)
    doc.save(path)


def table_look(table, kind="data"):
    table.autofit = False
    tpr = table._tbl.tblPr
    for tag in ("w:tblBorders", "w:tblCellMar", "w:tblLayout"):
        for old in tpr.findall(qn(tag)):
            tpr.remove(old)
    tpr.append(parse_xml(f'<w:tblLayout {nsdecls("w")} w:type="fixed"/>'))
    tpr.append(parse_xml(f'<w:tblCellMar {nsdecls("w")}><w:top w:w="70" w:type="dxa"/><w:left w:w="110" w:type="dxa"/><w:bottom w:w="70" w:type="dxa"/><w:right w:w="110" w:type="dxa"/></w:tblCellMar>'))
    grid = table._tbl.tblGrid.findall(qn("w:gridCol"))
    given = [int(g.get(qn("w:w")) or 1) for g in grid]
    if kind == "card":
        given = [32, 142]
    total = sum(given)
    # A table inside a list starts further in, so it has less room.
    inset = tpr.find(qn("w:tblInd"))
    room = WIDTH / 635 - (int(inset.get(qn("w:w")) or 0) if inset is not None else 0)
    widths = [int(room * g / total) for g in given]
    for g, w in zip(grid, widths):
        g.set(qn("w:w"), str(w))
    width = tpr.find(qn("w:tblW"))
    if width is None:
        width = OxmlElement("w:tblW")
        tpr.append(width)
    width.set(qn("w:type"), "dxa")
    width.set(qn("w:w"), str(sum(widths)))
    whole = len(table.rows) <= 9
    for r, row in enumerate(table.rows):
        trpr = row._tr.get_or_add_trPr()
        trpr.append(OxmlElement("w:cantSplit"))
        header = r == 0 and kind == "data"
        if header and trpr.find(qn("w:tblHeader")) is None:
            trpr.append(OxmlElement("w:tblHeader"))
        for c, cell in enumerate(row.cells):
            tcpr = cell._tc.get_or_add_tcPr()
            for tag in ("w:tcW", "w:tcBorders", "w:shd"):
                for old in tcpr.findall(qn(tag)):
                    tcpr.remove(old)
            tcpr.insert(0, parse_xml(f'<w:tcW {nsdecls("w")} w:w="{widths[c]}" w:type="dxa"/>'))
            tcpr.append(parse_xml(f'<w:tcBorders {nsdecls("w")}><w:bottom w:val="single" w:sz="4" w:space="0" w:color="{INK if header else RULE}"/></w:tcBorders>'))
            if header:
                shade(tcpr, INK)
            elif kind == "card" and c == 0 or kind == "data" and r % 2 == 0:
                shade(tcpr, PAPER)
            for p in cell.paragraphs:
                p.paragraph_format.space_before = p.paragraph_format.space_after = Pt(0)
                p.paragraph_format.keep_with_next = whole and r < len(table.rows) - 1 or None
                for run in p.runs:
                    run.font.size = Pt(8.5 if run.font.name != MONO and (run.style is None or run.style.name != "Verbatim Char") else 8)
                    if header:
                        run.font.color.rgb = rgb("FFFFFF")
                        run.font.bold = True
                    elif kind == "card" and c == 0:
                        run.font.bold = True


def field(p, code, shown="1"):
    for kind, value in (("begin", None), (None, code), ("separate", None), ("text", shown), ("end", None)):
        run = p.add_run()
        if kind in ("begin", "separate", "end"):
            char = OxmlElement("w:fldChar")
            char.set(qn("w:fldCharType"), kind)
            run._r.append(char)
        elif kind == "text":
            run.text = value
        else:
            node = OxmlElement("w:instrText")
            node.set(qn("xml:space"), "preserve")
            node.text = f" {value} "
            run._r.append(node)


def headings(doc):
    found = []
    for p in doc.paragraphs:
        if p.style.name in ("Heading 1", "Heading 2"):
            found.append((int(p.style.name[-1]), p))
    return found


def finish(raw, out, meta, logo, fonts, pages=None):
    """Adds everything pandoc can't. `pages` gives each heading's page number for the contents list."""
    doc = Document(raw)
    section = doc.sections[0]
    section.page_width, section.page_height = Mm(210), Mm(297)
    section.left_margin = section.right_margin = Mm(18)
    section.top_margin, section.bottom_margin = Mm(25), Mm(22)
    section.header_distance = section.footer_distance = Mm(11)
    section.different_first_page_header_footer = True
    for part, left, right in ((section.header, f"Brigalow {meta['title']}", None), (section.footer, f"Version {meta['version']}, {meta['date']}", "pages")):
        p = part.paragraphs[0]
        p.paragraph_format.tab_stops.add_tab_stop(WIDTH, WD_TAB_ALIGNMENT.RIGHT)
        p.add_run(left)
        if right:
            p.add_run("\tPage ")
            field(p, "PAGE")
            p.add_run(" of ")
            field(p, "NUMPAGES", str(meta.get("pages", 1)))
        for run in p.runs:
            run.font.size, run.font.name = Pt(7.5), SANS
            run.font.color.rgb = rgb(MUTED)
    for table in doc.tables:
        first = table.rows[0].cells[0].text.strip()
        if first == "Procedure" and len(table.columns) == 2:
            table._tbl.remove(table.rows[0]._tr)
            table_look(table, "card")
        else:
            table_look(table)
        after = table._tbl.getnext()
        if after is not None and after.tag == qn("w:tbl") or after is None:
            continue
        spacer = OxmlElement("w:p")
        spacer.append(parse_xml(f'<w:pPr {nsdecls("w")}><w:spacing w:before="0" w:after="0" w:line="160" w:lineRule="exact"/></w:pPr>'))
        table._tbl.addnext(spacer)
    # Space around callouts, without gaps inside them.
    paragraphs = doc.paragraphs
    for i, p in enumerate(paragraphs):
        if p.style.name in CALLOUTS:
            if i + 1 == len(paragraphs) or paragraphs[i + 1].style.name != p.style.name:
                p.paragraph_format.space_after = Pt(12)
            else:
                p.paragraph_format.space_after = Pt(6)
            if i and paragraphs[i - 1].style.name != p.style.name:
                p.paragraph_format.space_before = Pt(8)
    body = doc.element.body
    first = body[0]
    items = headings(doc)

    def add(element):
        first.addprevious(element)

    # Cover
    cover = doc.add_table(rows=1, cols=1)
    cell = cover.rows[0].cells[0]
    cover._tbl.tblPr.append(parse_xml(f'<w:tblCellMar {nsdecls("w")}><w:left w:w="560" w:type="dxa"/><w:right w:w="560" w:type="dxa"/></w:tblCellMar>'))
    cover.rows[0].height = Mm(168)
    tcpr = cell._tc.get_or_add_tcPr()
    tcpr.append(parse_xml(f'<w:tcBorders {nsdecls("w")}><w:bottom w:val="single" w:sz="48" w:space="0" w:color="{BRIGHT}"/></w:tcBorders>'))
    shade(tcpr, INK)
    p = cell.paragraphs[0]
    p.paragraph_format.space_before, p.paragraph_format.space_after = Pt(30), Pt(120)
    p.add_run().add_picture(str(logo), width=Mm(56))
    for text, size, colour, bold, after in ((meta["kicker"], 11.5, "F6A04A", True, 6), (meta["title"], 36, "FFFFFF", True, 16), (meta["subtitle"], 13, "CDD5E1", False, 0)):
        p = cell.add_paragraph()
        p.paragraph_format.space_after, p.paragraph_format.line_spacing = Pt(after), 1.08 if size > 20 else 1.25
        run = p.add_run(text)
        run.font.size, run.font.bold, run.font.name = Pt(size), bold, SANS
        run.font.color.rgb = rgb(colour)
    add(cover._tbl)
    gap = doc.add_paragraph()
    gap.paragraph_format.space_after = Pt(14)
    add(gap._p)
    facts = doc.add_table(rows=0, cols=2)
    for name, value in (("For", meta["audience"]), ("Version", meta["version"]), ("Date", meta["date"]), ("Published by", "Yuma IT")):
        cells = facts.add_row().cells
        for c, value_text, colour in ((cells[0], name, MUTED), (cells[1], value, INK)):
            c.paragraphs[0].paragraph_format.space_after = Pt(5)
            run = c.paragraphs[0].add_run(value_text)
            run.font.color.rgb = rgb(colour)
        cells[0].width, cells[1].width = Mm(38), Mm(136)
    add(facts._tbl)
    page = doc.add_paragraph()
    page.add_run().add_break(WD_BREAK.PAGE)
    add(page._p)
    # The front pages come from pandoc at the start of the body, up to the marker.
    marker = next(p for p in doc.paragraphs if p.text.strip() == "CONTENTS-GO-HERE")
    marker.style = doc.styles["Contents Heading"]
    marker.runs[0].text = "Contents"
    for extra in marker.runs[1:]:
        extra.text = ""
    marker.paragraph_format.page_break_before = True
    spot = marker._p
    for i, (level, heading) in enumerate(items):
        name = f"_Toc{i:05d}"
        start = parse_xml(f'<w:bookmarkStart {nsdecls("w")} w:id="{9000 + i}" w:name="{name}"/>')
        end = parse_xml(f'<w:bookmarkEnd {nsdecls("w")} w:id="{9000 + i}"/>')
        first_run = heading._p.find(qn("w:r"))
        first_run.addprevious(start)
        heading._p.append(end)
        entry = doc.add_paragraph(style=f"TOC {level}")
        link = parse_xml(f'<w:hyperlink {nsdecls("w")} w:anchor="{name}" w:history="1"/>')
        for bit in (re.sub(r"\s+", " ", heading.text.replace("\t", " ")).strip(), "\t", str((pages or {}).get(i, ""))):
            run = entry.add_run(bit)
            link.append(run._r)
        entry._p.append(link)
        if i == 0:
            for kind, value in (("begin", None), ("code", ' TOC \\o "1-2" \\h \\z \\u '), ("separate", None)):
                run = parse_xml(f'<w:r {nsdecls("w")}>' + (f'<w:instrText xml:space="preserve">{value}</w:instrText>' if kind == "code" else f'<w:fldChar w:fldCharType="{kind}"/>') + "</w:r>")
                link.addprevious(run)
        if i == len(items) - 1:
            entry._p.append(parse_xml(f'<w:r {nsdecls("w")}><w:fldChar w:fldCharType="end"/></w:r>'))
        spot.addnext(entry._p)
        spot = entry._p
    # A gap after each list, so what follows doesn't touch it.
    for p in doc.paragraphs:
        after = p._p.getnext()
        if p._p.pPr is not None and p._p.pPr.numPr is not None and after is not None:
            next_props = after.find(qn("w:pPr"))
            if after.tag == qn("w:tbl") or next_props is None or next_props.find(qn("w:numPr")) is None and next_props.find(qn("w:ind")) is None:
                p.paragraph_format.space_after = Pt(8)
    # Colour the numbers in headings, and name them the way the text does: "SOP 9", "Guide 4".
    for p in doc.paragraphs:
        if p.style.name in ("Heading 1", "Heading 2", "Heading 3") and p.runs and re.fullmatch(r"[\d.]+", p.runs[0].text.strip() or "x"):
            p.runs[0].font.color.rgb = rgb(ORANGE)
            if p.style.name == "Heading 1":
                p.runs[0].text = f"{meta['part']} {p.runs[0].text.strip()}"
                p.runs[0].font.size = Pt(11)
                for tab in p._p.iter(qn("w:tab")):
                    if tab.getparent().tag == qn("w:r"):
                        tab.getparent().replace(tab, OxmlElement("w:br"))
                        break
    core = doc.core_properties
    core.title, core.author, core.subject, core.language = f"Brigalow {meta['title']}", "Yuma IT", meta["subtitle"], "en-AU"
    core.created = core.modified = meta["when"]
    core.last_modified_by, core.comments = "Yuma IT", ""
    settings = doc.settings.element
    settings.insert(0, OxmlElement("w:embedTrueTypeFonts"))
    compat = settings.find(qn("w:compat"))
    if compat is None:
        compat = OxmlElement("w:compat")
        settings.append(compat)
    for old in list(compat):
        if old.get(qn("w:name")) == "compatibilityMode":
            compat.remove(old)
    compat.append(parse_xml(f'<w:compatSetting {nsdecls("w")} w:name="compatibilityMode" w:uri="http://schemas.microsoft.com/office/word" w:val="15"/>'))
    doc.save(out)
    embed(out, fonts)


def embed(path, fonts):
    """Puts the fonts inside the file, scrambled the way the Word format requires."""
    faces = {SANS: (("embedRegular", "sans-400"), ("embedBold", "sans-700")), MONO: (("embedRegular", "mono-400"),)}
    parts, relations, table = {}, [], []
    n = 0
    for family, styles in faces.items():
        inner = ""
        for tag, face in styles:
            n += 1
            key = uuid.uuid5(uuid.NAMESPACE_URL, f"brigalow/{face}")
            data = bytearray(fonts[face].read_bytes())
            mask = key.bytes[::-1]
            for i in range(32):
                data[i] ^= mask[i % 16]
            parts[f"word/fonts/font{n}.odttf"] = bytes(data)
            relations.append(f'<Relationship Id="rId{n}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/font" Target="fonts/font{n}.odttf"/>')
            inner += f'<w:{tag} r:id="rId{n}" w:fontKey="{{{str(key).upper()}}}"/>'
        pitch = "fixed" if family == MONO else "variable"
        table.append(f'<w:font w:name="{family}"><w:charset w:val="00"/><w:family w:val="auto"/><w:pitch w:val="{pitch}"/>{inner}</w:font>')
    parts["word/fontTable.xml"] = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:fonts xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
                                   f'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">{"".join(table)}</w:fonts>').encode()
    parts["word/_rels/fontTable.xml.rels"] = f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">{"".join(relations)}</Relationships>'.encode()
    with zipfile.ZipFile(path) as old:
        kept = {i.filename: old.read(i.filename) for i in old.infolist() if i.filename not in parts}
    types = kept["[Content_Types].xml"].decode()
    if "odttf" not in types:
        types = types.replace("<Default ", '<Default Extension="odttf" ContentType="application/vnd.openxmlformats-officedocument.obfuscatedFont"/><Default ', 1)
    if "/word/fontTable.xml" not in types:
        types = types.replace("</Types>", '<Override PartName="/word/fontTable.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.fontTable+xml"/></Types>')
    kept["[Content_Types].xml"] = types.encode()
    rels = kept["word/_rels/document.xml.rels"].decode()
    if "fontTable.xml" not in rels:
        kept["word/_rels/document.xml.rels"] = rels.replace("</Relationships>", '<Relationship Id="rIdFontTable" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/fontTable" Target="fontTable.xml"/></Relationships>').encode()
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as new:
        for name, data in {**kept, **parts}.items():
            info = zipfile.ZipInfo(name, (2026, 12, 23, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            new.writestr(info, data)
