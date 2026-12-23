# /// script
# requires-python = ">=3.11"
# dependencies = ["fonttools", "brotli", "python-docx", "pillow"]
# ///
"""Builds Brigalow's documents as PDF and Word.

    uv run docs/documents/build/build.py                 everything
    uv run docs/documents/build/build.py user-guide      one document
    uv run docs/documents/build/build.py --diagrams      only the diagrams

Needs uv, pandoc 3, WeasyPrint, Poppler, LibreOffice and Google Chrome. LibreOffice works out the page numbers
in Word's contents list. Chrome turns diagrams into pictures."""
import concurrent.futures
import datetime
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

import diagrams
import draw
import fonts
import word
from PIL import Image

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
REPO = ROOT.parents[1]
CHROME = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
MARKDOWN = "markdown+pipe_tables+fenced_divs+bracketed_spans+table_captions-implicit_figures+implicit_figures"
DOCS = json.loads((ROOT / "documents.json").read_text())
COMMON = DOCS["common"]


def run(*command, **options):
    done = subprocess.run([str(c) for c in command], capture_output=True, text=True, **options)
    if done.returncode:
        raise SystemExit(f"{command[0]} failed: {done.stderr[-2000:]}")
    return done.stdout


def picture(diagram, folder):
    """A PNG at twice the size, with few colours so the repository stays small."""
    source, raw = folder / f"{diagram.name}.web.svg", folder / f"{diagram.name}.raw.png"
    source.write_text(diagram.to_svg(embed=True))
    with tempfile.TemporaryDirectory() as profile:
        run(CHROME, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--force-device-scale-factor=2", f"--user-data-dir={profile}",
            f"--window-size={diagram.w},{diagram.h}", f"--screenshot={raw}", source.as_uri())
    image = Image.open(raw).convert("RGB").quantize(160, dither=Image.Dither.NONE)
    image.save(ROOT / "diagrams" / f"{diagram.name}.png", optimize=True)


def make_diagrams():
    return [make() for make in diagrams.ALL]


# Step in azure-setup.md: section in the Azure Deployment Guide
SECTIONS = {"1": "5.1", "2": "5.2", "3": "5.3", "4": "6.1", "5": "6.2", "6": "8", "7": "9", "8": "9", "9": "12"}


def setup_step(heading, name):
    """One section of a file in docs/guides, so the commands are written in one place only."""
    guide = (REPO / f"docs/guides/{name}.md").read_text()
    found = re.search(rf"^## {re.escape(heading)}\n(.*?)(?=^## |\Z)", guide, re.S | re.M)
    assert found, f"{name}.md has no section called {heading}"
    text = re.sub(r"\[([^\]]+)\]\((?!http)[^)]*\)", r"\1", found[1]).strip()
    # The guide counts steps. This document has its own section numbers.
    if name != "azure-setup":
        return text
    if heading == "Upgrading":  # a whole section here, so its own headings move up a level
        text = re.sub(r"^### ", "## ", text, flags=re.M)
    return re.sub(r"\bstep (\d)\b", lambda m: f"section {SECTIONS[m[1]]}", text)


def control(doc):
    rows = [("Document", f"Brigalow {doc['title']}"), ("Version", COMMON["version"]), ("Date", COMMON["date"]), ("Status", doc.get("status", "Issued for review")),
            ("Describes", COMMON["describes"]), ("Sharing", "Public. It has no client, tenant or personal details"), ("Next review", "When Brigalow changes, or within 12 months")]
    text = "## About this document {.unnumbered .unlisted}\n\n" + doc["about"] + "\n\n"
    text += "## Document control {.unnumbered .unlisted}\n\n| Item | Detail |\n|---|---|\n" + "".join(f"| {a} | {b} |\n" for a, b in rows)
    text += "\n## Version history {.unnumbered .unlisted}\n\n| Version | Date | What changed |\n|---|---|---|\n" + "".join(f"| {a} | {b} | {c} |\n" for a, b, c in doc.get("history", COMMON["history"]))
    if doc.get("sign_off"):
        text += "\n## Review and approval {.unnumbered .unlisted}\n\nFor your organisation to fill in.\n\n| Name | Role | Decision | Date |\n|---|---|---|---|\n" + "".join(f"| | {role} | | |\n" for role in doc["sign_off"])
    return text


def build(name, work, made):
    doc = DOCS["documents"][name]
    meta = {**{k: doc[k] for k in ("title", "kicker", "subtitle", "audience")}, "part": doc.get("part", "Section"), "version": COMMON["version"], "date": COMMON["date"], "when": datetime.datetime.fromisoformat(COMMON["iso"])}
    sources = sorted((ROOT / "source" / name).glob("[0-9][0-9]-*.md"))
    folder = work / name
    folder.mkdir()
    front = folder / "front.md"
    front.write_text(control(doc))
    body = "\n\n".join(s.read_text() for s in sources)
    body = re.sub(r"^\{\{([\w-]+): (.+)\}\}$", lambda m: setup_step(m[2], {"setup": "azure-setup"}.get(m[1], m[1])), body, flags=re.M)
    # A question alone on its line keeps its answer on the next line.
    body = re.sub(r"^(\*\*.+\?\*\*)$", r"\1\\", body, flags=re.M)
    for wrong in re.findall(r"!\[[^\]]*\]\(([^)]+)\)", body):
        assert (ROOT / wrong).is_file(), f"{name}: missing picture {wrong}"
    html_front = run("pandoc", front, "-f", MARKDOWN, "-t", "html5", "--lua-filter", HERE / "filter.lua")
    # PDF
    text = folder / "body.md"
    # WeasyPrint turns arrowheads and some icons the wrong way in SVG, so the PDF uses the pictures too.
    text.write_text(body.replace("(diagrams/", f"({(ROOT / 'diagrams').as_uri()}/").replace("(images/", f"({(ROOT / 'images').as_uri()}/"))
    page = work / f"{name}.html"
    (folder / "meta.json").write_text(json.dumps({"title": meta["title"], "part": doc.get("part", "Section")}))
    run("pandoc", text, "-f", MARKDOWN, "-t", "html5", "--standalone", "--template", HERE / "page.html", "--lua-filter", HERE / "filter.lua", "--number-sections", "--toc", "--toc-depth", doc.get("toc", 2),
        "--syntax-highlighting=none", "--metadata-file", folder / "meta.json", "-V", f"control={html_front}", *[x for k in ("kicker", "subtitle", "audience", "version", "date") for x in ("-V", f"{k}={meta[k]}")], "-o", page)
    # WeasyPrint ignores a list's start number, so say it in CSS.
    page.write_text(re.sub(r'<ol start="(\d+)"', lambda m: f'<ol style="counter-reset: list-item {int(m[1]) - 1}"', page.read_text()))
    pdf = ROOT / f"Brigalow-{doc['file']}.pdf"
    done = subprocess.run(["weasyprint", "--quiet", "--optimize-images", "--pdf-variant", "pdf/ua-1", str(page), str(pdf)], capture_output=True, text=True)
    if done.returncode:
        raise SystemExit(f"weasyprint failed on {name}: {done.stderr[-1500:]}")
    pages = int(re.search(r"Pages:\s+(\d+)", run("pdfinfo", pdf)).group(1))
    # Word
    marker = "\n\nCONTENTS-GO-HERE\n\n"
    raw, out = folder / "raw.docx", ROOT / f"Brigalow-{doc['file']}.docx"
    whole = folder / "word.md"
    fronts = re.sub(r"^## (.+?) \{.*\}$", r'::: {custom-style="Front Heading"}\n\1\n:::', control(doc), flags=re.M)
    whole.write_text(fronts + marker + re.sub(r"^```\w+$", "```", body, flags=re.M))
    run("pandoc", whole, "-f", MARKDOWN, "-t", "docx", "--reference-doc", work / "reference.docx", "--lua-filter", HERE / "filter.lua", "--number-sections", "--syntax-highlighting=none", "--resource-path", ROOT, "-o", raw)
    word.finish(raw, folder / "first.docx", meta, work / "logo.png", made)
    office = tempfile.mkdtemp(dir=folder)
    run("soffice", f"-env:UserInstallation=file://{office}", "--headless", "--convert-to", "pdf", "--outdir", folder, folder / "first.docx")
    sheets = run("pdftotext", "-layout", folder / "first.pdf", "-").split("\f")
    from docx import Document
    where, at = {}, 0
    squash = lambda s: re.sub(r"\s+", "", s)
    flat = [squash(s) for s in sheets]
    titles = [squash(p.text) for _, p in word.headings(Document(raw))]
    start = next((i for i, s in enumerate(flat) if titles[0] in s and i > 1 and "Contents" not in s and s.count("....") < 4), 0)
    at = start
    for i, title in enumerate(titles):
        found = next((n for n in range(at, len(flat)) if title in flat[n]), None)
        if found is not None:
            at = found
            where[i] = found + 1
    word.finish(raw, out, {**meta, "pages": len(sheets) - 1}, work / "logo.png", made, where)
    lost = len(titles) - len(where)
    return f"{doc['file']}: {pages} pages (PDF), {len(sheets) - 1} (Word)" + (f", {lost} headings not found for the contents" if lost else "")


def main():
    wanted = [a for a in sys.argv[1:] if not a.startswith("-")]
    (ROOT / "diagrams").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="brigalow-docs-") as temp:
        work = pathlib.Path(temp)
        made = fonts.make(work / "fonts")
        draw.FONTS.update(made)
        drawn = make_diagrams()
        if not wanted or "--diagrams" in sys.argv:
            for d in drawn:
                (ROOT / "diagrams" / f"{d.name}.drawio").write_text(d.to_drawio())
            with concurrent.futures.ThreadPoolExecutor(5) as pool:
                list(pool.map(lambda d: picture(d, work), drawn))
            print(len(drawn), "diagrams")
        if "--diagrams" in sys.argv:
            return
        shutil.copy(HERE / "style.css", work)
        (work / "fonts.css").write_text("".join(f'@font-face {{ font-family: "IBM Plex {"Mono" if n.startswith("mono") else "Sans"}"; font-weight: {n[-3:]}; src: url("fonts/{n}.ttf"); }}\n' for n in made))
        logo = (REPO / "crates/brigalow-server/templates/_logo.html").read_text()
        colours = "<style>.logo-light{stop-color:#ff9a2e}.logo-deep{stop-color:#eb6c0f}.logo-word{fill:#ffffff}</style>"
        logo = logo.replace('<svg class="logo"', '<svg xmlns="http://www.w3.org/2000/svg" width="916" height="176"', 1).replace("<defs>", colours + "<defs>", 1).replace('class="logo-light"', 'stop-color="#ff9a2e"').replace('class="logo-deep"', 'stop-color="#eb6c0f"').replace('class="logo-word"', 'fill="#ffffff"')
        (work / "logo.svg").write_text(logo)
        run("rsvg-convert", "-w", "1100", work / "logo.svg", "-o", work / "logo.png")
        mark = re.search(r"(<path fill-rule.*?)</g>", logo, re.S).group(1)
        (work / "art.svg").write_text(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 41 44" width="410" height="440"><g fill="#1a2233" stroke="#1a2233" stroke-width="0" stroke-linecap="round">{mark}</g></svg>')
        word.reference(work / "reference.docx")
        names = wanted or list(DOCS["documents"])
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            for line in pool.map(lambda n: build(n, work, made), names):
                print(line)


main()
