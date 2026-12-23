"""The words of each document, for the PDF, Word and Confluence editions."""
import json
import pathlib
import re

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
REPO = ROOT.parents[1]
MARKDOWN = "markdown+pipe_tables+fenced_divs+bracketed_spans+table_captions-implicit_figures+implicit_figures"
DOCS = json.loads((ROOT / "documents.json").read_text())
COMMON = DOCS["common"]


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


def body(name):
    """A whole document, with the sections it shares with docs/guides put in."""
    text = "\n\n".join(s.read_text() for s in sorted((ROOT / "source" / name).glob("[0-9][0-9]-*.md")))
    text = re.sub(r"^\{\{([\w-]+): (.+)\}\}$", lambda m: setup_step(m[2], {"setup": "azure-setup"}.get(m[1], m[1])), text, flags=re.M)
    for wrong in re.findall(r"!\[[^\]]*\]\(([^)]+)\)", text):
        assert (ROOT / wrong).is_file(), f"{name}: missing picture {wrong}"
    return text
