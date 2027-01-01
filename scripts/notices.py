"""Writes the licence notices for everything that's built into Brigalow, from Cargo.lock and the files in static/vendor.

python3 scripts/notices.py            write crates/brigalow-server/static/notices.txt again, after changing a dependency
python3 scripts/notices.py --check    fail if it's out of date. Every build does this

Only what ends up in the Linux programs counts: not tests, build tools or other platforms. The sandbox's image has
PowerShell, ClamAV and Debian packages, which keep their own notices inside it.
"""
import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
OUT = ROOT / "crates/brigalow-server/static/notices.txt"
VENDOR = ROOT / "crates/brigalow-server/static/vendor"
NAMES = ("LICENSE", "LICENCE", "COPYING", "NOTICE", "UNLICENSE", "COPYRIGHT")
# What the browser gets, which Cargo doesn't know about.
OURS = [
    ("htmx 4.0.1", "0BSD", "https://github.com/bigskysoftware/htmx", "htmx-LICENSE"),
    ("UI SDK core 0.1.0-beta.6 (stylesheet)", "Apache-2.0", "https://github.com/vercel-labs/ui", "ui-sdk-LICENSE"),
    ("Geist 5.3.0 (font)", "OFL-1.1", "https://github.com/vercel/geist-font", "fonts/OFL-Geist.txt"),
    ("IBM Plex Mono 5.3.2 (font)", "OFL-1.1", "https://github.com/IBM/plex", "fonts/OFL.txt"),
    ("The Rust standard library", "MIT OR Apache-2.0", "https://github.com/rust-lang/rust", "../../../../LICENSE"),
]


def shipped():
    """Every library that the programs are built from, and not only tested or built with."""
    found = json.loads(subprocess.run(
        ["cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", "x86_64-unknown-linux-gnu"],
        cwd=ROOT, check=True, capture_output=True, text=True).stdout)
    packages = {p["id"]: p for p in found["packages"]}
    nodes = {n["id"]: n for n in found["resolve"]["nodes"]}
    todo = [i for i, p in packages.items() if p["name"] in ("brigalow-server", "brig") and not p["source"]]
    seen = set()
    while todo:
        if (i := todo.pop()) in seen:
            continue
        seen.add(i)
        todo += [d["pkg"] for d in nodes[i]["deps"] if any(k["kind"] is None for k in d["dep_kinds"])]
    return sorted((packages[i] for i in seen if packages[i]["source"]), key=lambda p: (p["name"], p["version"]))


def notices():
    texts, lines = {}, []

    def add(text, who):
        text = "\n".join(line.rstrip() for line in text.replace("\r\n", "\n").strip().split("\n"))
        texts.setdefault(text, []).append(who)

    for name, licence, link, file in OURS:
        lines.append(f"{name} | {licence} | {link}")
        add((VENDOR / file).read_text(), name)
    for p in shipped():
        who = f"{p['name']} {p['version']}"
        lines.append(f"{who} | {p['license'] or 'see its licence file'} | {p['repository'] or 'https://crates.io/crates/' + p['name']}")
        # Some carry other people's code in a folder of its own, with its own licence.
        top = pathlib.Path(p["manifest_path"]).parent
        files = sorted(f for f in top.rglob("*") if f.is_file() and f.name.upper().startswith(NAMES) and f.suffix in ("", ".md", ".txt", ".html")
                       or f.is_file() and f.name.upper().startswith(("LICENSE-", "LICENCE-")) and f.suffix not in (".rs", ".py"))
        files = [f for f in files if not {"tests", "benches", "examples", "fuzz"} & set(f.relative_to(top).parts[:-1])]
        for f in files:
            add(f.read_text(errors="replace"), who)
        if not files:
            add(f"{who} came without a licence file. Its authors say that its licence is {p['license']}. Authors: {', '.join(p['authors']) or 'not given'}.", who)
    out = ["Brigalow is made with the software below. Thank you to everyone who wrote it.", "",
           "Brigalow itself is under the Apache License 2.0. This list is made from its source by scripts/notices.py.", "",
           f"{len(lines)} parts: name | licence | where it comes from", "", *lines, ""]
    for text, who in sorted(texts.items(), key=lambda t: (t[1][0].lower(), t[0])):
        out += ["=" * 80, "For: " + ", ".join(who), "=" * 80, "", text, ""]
    return "\n".join(out)


if __name__ == "__main__":
    text = notices()
    if "--check" in sys.argv:
        if not OUT.exists() or OUT.read_text() != text:
            raise SystemExit("The licence notices are out of date. Run python3 scripts/notices.py and commit the result.")
        print("The licence notices are right.")
    else:
        OUT.write_text(text)
        print(f"{len(text) // 1024} KB")
