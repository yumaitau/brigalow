# /// script
# requires-python = ">=3.11"
# dependencies = ["python-docx", "pillow"]
# ///
"""Builds the Confluence edition: one Word file for each page, in docs/confluence. The same pages go in
docs/confluence/markdown as Markdown, each set with its own pictures, for apps that import Markdown and for GitHub.

    uv run docs/documents/build/confluence.py                 everything
    uv run docs/documents/build/confluence.py user-guide      one document

Confluence makes one page from each Word file and uses the file's name as the title. So each file is small, plain and
complete: no cover, contents list, headers or drawings, and pictures no bigger than 900 by 1200.
Needs uv and pandoc 3."""
import concurrent.futures
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.parse

import docx
import source
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Pt, RGBColor
from PIL import Image

HERE = pathlib.Path(__file__).resolve().parent
OUT = source.REPO / "docs/confluence"
PLAIN = OUT / "markdown"
PICTURE = r"\]\(((?:images|diagrams|\.\./proof)/[^)]+)\)"
# Atlassian allows 30 files at once, 10 MB each and 50 MB together. A folder with more is imported in two goes, and then the README
# has to name it.
MOST_FILES, MOST_EACH, MOST_TOGETHER = 30, 5_000_000, 50_000_000
LARGEST = (900, 1200)
SHADES = {"note": "E8F3FB", "warning": "FFF4D6", "danger": "FBE6E6", "say": "F2F4F7", "good": "E5F5EA", "code": "F2F4F7"}


def title(doc, number, heading):
    """How the page is named, matching the way other pages refer to it: 'SOP 9', or 'Azure Deployment Guide 12'."""
    name = "SOP" if doc["part"] == "SOP" else doc["title"]
    return f"{name} {number} - " + re.sub(r'[\\/:*?"<>|#]', "", heading).strip()


def split(body):
    """The body as (heading, text) for each page. A '#' inside a code block isn't a heading."""
    pages, fenced = [], False
    for line in body.splitlines():
        if re.match(r"\s*```", line):
            fenced = not fenced
        if not fenced and line.startswith("# "):
            pages.append((re.sub(r"\s*\{.*\}$", "", line[2:]).strip(), []))
        else:
            pages[-1][1].append(line)
    return [(h, "\n".join(lines).strip() + "\n") for h, lines in pages]


def numbered(text, number):
    """Section numbers go in the words, because other pages say 'section 10.3'."""
    count, fenced, out = 0, False, []
    for line in text.splitlines():
        if re.match(r"\s*```", line):
            fenced = not fenced
        if not fenced and line.startswith("## "):
            count += 1
            line = f"## {number}.{count} {line[3:]}"
        out.append(line)
    return "\n".join(out) + "\n"


def picture(path, folder):
    # Two folders of proof can hold pictures with the same name.
    small = folder / (path.name if path.parent.parent == source.ROOT else f"{path.parent.name}-{path.name}")
    if not small.exists():
        image = Image.open(path).convert("RGB")
        image.thumbnail(LARGEST, Image.Resampling.LANCZOS)
        image.quantize(200, dither=Image.Dither.NONE).save(small, optimize=True)
    return small


def shade(cell, colour):
    mark = OxmlElement("w:shd")
    for key, value in (("val", "clear"), ("color", "auto"), ("fill", colour)):
        mark.set(qn("w:" + key), value)
    cell._tc.get_or_add_tcPr().append(mark)


def finish(raw, out, heading):
    """Boxes for code and notes, which pandoc leaves as styled paragraphs that Confluence would flatten."""
    document = docx.Document(raw)
    body = document.element.body
    for table in document.tables:
        table.style = "Table Grid"
        table.alignment = WD_TABLE_ALIGNMENT.LEFT
        for row in table.rows:
            if row._tr.trPr is not None and row._tr.trPr.find(qn("w:tblHeader")) is not None:
                for cell in row.cells:
                    shade(cell, "E9EDF2")
                    for run in (r for p in cell.paragraphs for r in p.runs):
                        run.bold = True
    boxed = {"Source Code": "code", **{f"Box {k}": k for k in SHADES}}
    group = []

    def close():
        if not group:
            return
        kind = boxed[group[0].style.name]
        table = document.add_table(1, 1, style="Table Grid")
        cell = table.cell(0, 0)
        shade(cell, SHADES[kind])
        before = group[0]._p.getprevious()
        group[0]._p.addprevious(table._tbl)
        # Two tables that touch become one.
        if before is not None and before.tag == qn("w:tbl"):
            table._tbl.addprevious(OxmlElement("w:p"))
        cell._tc.remove(cell.paragraphs[0]._p)
        for paragraph in group:
            cell._tc.append(paragraph._p)
        table._tbl.addnext(OxmlElement("w:p"))
        group.clear()

    for paragraph in list(document.paragraphs):
        name = paragraph.style.name
        follows = group and paragraph._p.getprevious() is group[-1]._p and paragraph.style.name == group[0].style.name
        if not follows or name == "Source Code":
            close()
        if name in boxed:
            group.append(paragraph)
    close()
    for run in (r for p in body.iter(qn("w:p")) for r in p.iter(qn("w:r"))):
        style = run.find(qn("w:rPr") + "/" + qn("w:rStyle"))
        if style is not None and style.get(qn("w:val")) == "VerbatimChar":
            fonts = run.find(qn("w:rPr")).find(qn("w:rFonts"))
            if fonts is None:
                fonts = OxmlElement("w:rFonts")
                run.find(qn("w:rPr")).append(fonts)
            for key in ("ascii", "hAnsi", "cs"):
                fonts.set(qn("w:" + key), "Courier New")
    document.core_properties.title = heading
    document.core_properties.author = "Brigalow"
    document.save(out)


def reference(path):
    """Word's ordinary styles, plus one for each kind of box."""
    raw = path.with_suffix(".raw.docx")
    raw.write_bytes(subprocess.run(["pandoc", "--print-default-data-file", "reference.docx"], check=True, capture_output=True).stdout)
    document = docx.Document(raw)
    for name, style in ((s.name, s) for s in document.styles if s.type == 1):
        if name.startswith("Heading") or name in ("Title", "Normal", "Body Text", "First Paragraph", "Compact", "Image Caption", "Table Caption"):
            style.font.name = "Arial"
            style.font.color.rgb = RGBColor(0x0D, 0x11, 0x1B)
            style.font.bold = True if name.startswith("Heading") else None
            for key in ("asciiTheme", "hAnsiTheme", "eastAsiaTheme", "cstheme"):
                fonts = style.element.rPr.find(qn("w:rFonts"))
                if fonts is not None:
                    fonts.attrib.pop(qn("w:" + key), None)
    grid = document.styles.add_style("Table Grid", 3)
    borders = OxmlElement("w:tblBorders")
    for side in ("top", "left", "bottom", "right", "insideH", "insideV"):
        line = OxmlElement("w:" + side)
        for key, value in (("val", "single"), ("sz", "4"), ("space", "0"), ("color", "C5CCD6")):
            line.set(qn("w:" + key), value)
        borders.append(line)
    properties = OxmlElement("w:tblPr")
    properties.append(borders)
    grid.element.append(properties)
    for kind in SHADES:
        style = document.styles.add_style(f"Box {kind}", 1)
        style.base_style = document.styles["Normal"]
        style.font.name, style.font.size = "Arial", Pt(11)
    # Pandoc uses this style without defining it.
    code = document.styles.add_style("Source Code", 1)
    code.base_style = document.styles["Normal"]
    code.font.name, code.font.size = "Courier New", Pt(9)
    document.save(path)


def page(job):
    name, number, heading, text, folder, work, art = job
    doc = source.DOCS["documents"][name]
    whole = title(doc, number, heading) if number else heading
    if number and doc["part"] != "SOP":
        text = numbered(text, number)
    markdown(name, number, whole, text, folder.name, work, art)
    text = re.sub(PICTURE, lambda m: f"]({picture(source.ROOT / m[1], art)})", text)
    draft = work / f"{name}-{number}.md"
    draft.write_text(text)
    raw = draft.with_suffix(".docx")
    subprocess.run(["pandoc", draft, "-f", source.MARKDOWN, "-t", "docx", "--reference-doc", work / "reference.docx", "--lua-filter", HERE / "confluence.lua", "--syntax-highlighting=none", "-o", raw], check=True)
    out = folder / f"{whole}.docx"
    finish(raw, out, whole)
    assert out.stat().st_size < MOST_EACH, f"{out.name} is too big for Confluence"
    return out


def markdown(name, number, whole, text, folder, work, art):
    """The same page as Markdown. Only the first page of a set links to others, because it's the only one that lists them."""
    out, used = PLAIN / folder, set()

    def move(m):
        small = picture(source.ROOT / m[1], art)
        used.add(small)
        return f"](images/{small.name})"

    text = re.sub(PICTURE, move, text)
    if not number:
        text = re.sub(r"^\| (.+?) \|$", lambda m: m[0] if m[1] == "Page" else f"| [{m[1]}]({urllib.parse.quote(m[1])}.md) |", text, flags=re.M)
    draft = work / f"{name}-{number}.plain.md"
    draft.write_text(text)
    body = subprocess.run(["pandoc", draft, "-f", source.MARKDOWN, "-t", "gfm-raw_html", "--wrap=none", "--lua-filter", HERE / "markdown.lua"], check=True, capture_output=True, text=True).stdout
    assert not re.search(r"^\s*<(?:img|table|div|figure|span)\b", body, re.M), f"{whole} has HTML in it"
    (out / "images").mkdir(parents=True, exist_ok=True)
    for small in used:
        shutil.copy(small, out / "images")
    (out / f"{whole}.md").write_text(f"# {whole}\n\n{body}")


def start(doc, pages):
    """The first page of each set: what it covers, and what's in it."""
    rows = "".join(f"| {title(doc, i, h)} |\n" for i, (h, _) in enumerate(pages, 1))
    return (f"{doc['subtitle']}\n\n**For:** {doc['audience']}\n\n{doc['about']}\n\n## Pages in this set\n\n| Page |\n|---|\n{rows}\n"
            f"Version {source.COMMON['version']}, {source.COMMON['date']}. Describes {source.COMMON['describes']}.\n")


def main():
    names = sys.argv[1:] or list(source.DOCS["documents"])
    with tempfile.TemporaryDirectory(prefix="brigalow-confluence-") as temp:
        work = pathlib.Path(temp)
        art = work / "art"
        art.mkdir()
        reference(work / "reference.docx")
        jobs = []
        for order, name in enumerate(source.DOCS["documents"], 1):
            if name not in names:
                continue
            doc = source.DOCS["documents"][name]
            folder = OUT / f"{order} {doc['title']}"
            shutil.rmtree(folder, ignore_errors=True)
            folder.mkdir(parents=True)
            shutil.rmtree(PLAIN / folder.name, ignore_errors=True)
            pages = split(source.body(name))
            if len(pages) >= MOST_FILES:
                told = (OUT / "README.md").read_text()
                assert len(pages) < 2 * MOST_FILES and f"`{folder.name}` has more than {MOST_FILES} files" in told, f"{name} has too many pages to import at once"
            jobs.append((name, 0, f"{doc['title']} - Start here", start(doc, pages), folder, work, art))
            jobs += [(name, i, h, t, folder, work, art) for i, (h, t) in enumerate(pages, 1)]
        for m in {m for j in jobs for m in re.findall(PICTURE, j[3])}:
            picture(source.ROOT / m, art)
        with concurrent.futures.ThreadPoolExecutor(6) as pool:
            made = list(pool.map(page, jobs))
        assert len({p.name for p in made}) == len(made), "two pages have the same title"
        for folder in sorted({p.parent for p in made}):
            files = [p for p in made if p.parent == folder]
            size = sum(p.stat().st_size for p in files)
            assert size < MOST_TOGETHER, f"{folder.name} is too big to import at once"
            print(f"{folder.name}: {len(files)} pages, {size / 1e6:.1f} MB")


main()
