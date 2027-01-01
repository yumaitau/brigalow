#!/usr/bin/env python3
"""The files that come with each published version, so that an organisation can check its copy and say what's in it.

python3 scripts/release_files.py make             for whoever publishes a version: write docs/releases/<version>
python3 scripts/release_files.py check            for everyone: is this copy exactly what was published?
python3 scripts/release_files.py built IMAGE ...  after building: what's really in your own images. Needs Syft

`make` writes SHA256SUMS (every file in the source), inventory.cdx.json (every library, font and base image, in the
CycloneDX format) and build-record.json. None of them is signed. `check` only needs Python, and no network. It can't tell
who published a copy, so compare the code it prints with whoever supplied Brigalow to you.
"""
import argparse
import datetime
import hashlib
import json
import pathlib
import re
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import notices  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[1]
RELEASES = "docs/releases/"
DOCKERFILES = ("Dockerfile", "deploy/sandbox/Dockerfile", "deploy/sandbox-windows/Dockerfile")


def run(*command, cwd=None):
    return subprocess.run(command, cwd=cwd or ROOT, check=True, capture_output=True, text=True).stdout.strip()


def version(root=ROOT):
    return json.loads((root / "docs/documents/documents.json").read_text())["common"]["version"]


def digest(path):
    found = hashlib.sha256()
    with open(path, "rb") as file:
        while block := file.read(1 << 20):
            found.update(block)
    return found.hexdigest()


def tracked(root):
    """Every file in the source, apart from these lists themselves."""
    names = run("git", "ls-files", "-z", cwd=root).split("\0")
    return sorted(n for n in names if n and not n.startswith(RELEASES))


def sums(root, names):
    """The format of sha256sum, so that `sha256sum --check` reads it too."""
    return "".join(f"{digest(root / n)}  {n}\n" for n in names)


def read_sums(text):
    found = {}
    for line in text.splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        path = pathlib.PurePosixPath(match[2]) if match else None
        if not match or path.is_absolute() or ".." in path.parts or match[2] in found:
            raise SystemExit(f"SHA256SUMS has a line that can't be right: {line[:80]!r}")
        found[match[2]] = match[1]
    return found


def base_images(root=ROOT):
    """What each image is built on, and whether that's one exact image."""
    found = {}
    for file in DOCKERFILES:
        stages = set()
        for line in (root / file).read_text().splitlines():
            match = re.match(r"FROM\s+(\S+)(?:\s+AS\s+(\S+))?", line, re.IGNORECASE)
            if not match:
                continue
            if match[1] not in stages:
                name, _, exact = match[1].partition("@")
                found.setdefault(name, {"name": name, "digest": exact or None, "used_by": []})
                if file not in found[name]["used_by"]:
                    found[name]["used_by"].append(file)
            if match[2]:
                stages.add(match[2])
    return list(found.values())


def inventory(root=ROOT):
    """Only what ends up in the programs and pages. What Debian and Windows put in an image is different each day it's
    built, so that's in the list that `built` makes."""
    checksums = {}
    for block in (root / "Cargo.lock").read_text().split("[[package]]")[1:]:
        value = dict(re.findall(r'^(name|version|checksum) = "([^"]+)"$', block, re.MULTILINE))
        if "checksum" in value:
            checksums[value["name"], value["version"]] = value["checksum"]
    parts = []
    for name, licence, link, _ in notices.OURS:
        words = name.split(" ")
        number = next((w for w in words if w[0].isdigit()), None)
        part = {"type": "library", "name": name if not number else name.replace(f" {number}", ""), "licenses": [{"expression": licence}],
                "externalReferences": [{"type": "website", "url": link}]}
        parts.append(part | ({"version": number} if number else {}))
    for p in notices.shipped():
        ref = f"pkg:cargo/{p['name']}@{p['version']}"
        part = {"type": "library", "bom-ref": ref, "name": p["name"], "version": p["version"], "purl": ref}
        if p["license"]:
            # Cargo used to allow a slash for "or". The format for licences doesn't.
            part["licenses"] = [{"expression": re.sub(r"\s*/\s*", " OR ", p["license"])}]
        if checksum := checksums.get((p["name"], p["version"])):
            part["hashes"] = [{"alg": "SHA-256", "content": checksum}]
        parts.append(part)
    for image in base_images(root):
        name, _, tag = image["name"].rpartition(":")
        part = {"type": "container", "name": name, "version": tag}
        if image["digest"]:
            part["hashes"] = [{"alg": "SHA-256", "content": image["digest"].removeprefix("sha256:")}]
        parts.append(part)
    powershell = (root / "deploy/sandbox/Dockerfile").read_text()
    number = re.search(r"releases/download/v([0-9.]+)/powershell-", powershell)[1]
    for arch, checksum in re.findall(r"arch=(\w+) sum=([0-9a-f]{64})", powershell):
        parts.append({"type": "application", "name": f"PowerShell for Linux ({arch})", "version": number, "licenses": [{"expression": "MIT"}],
                      "hashes": [{"alg": "SHA-256", "content": checksum}], "externalReferences": [{"type": "website", "url": "https://github.com/PowerShell/PowerShell"}]})
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": {"type": "application", "name": "Brigalow", "version": version(root), "licenses": [{"expression": "Apache-2.0"}]}},
            "components": parts}


def record(root, names):
    def first(*command):
        try:
            return run(*command, cwd=root).splitlines()[0]
        except (OSError, subprocess.CalledProcessError, IndexError):
            return None
    return {
        "signed": False,
        "note": "Nobody has signed this. It says how this version was put together, and it doesn't prove who did it.",
        "version": version(root),
        "source_commit": run("git", "rev-parse", "HEAD", cwd=root),
        "made": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "files": len(names),
        "tools": {"git": first("git", "--version"), "rust": first("rustc", "--version"), "cargo": first("cargo", "--version"), "python": sys.version.split()[0]},
        "base_images": base_images(root),
        "not_pinned": ["Debian packages are the newest on the day an image is built", "The Windows base image is the newest for its tag, so that it gets security updates"],
        "images": "Each organisation builds its own from this source. `release_files.py built` records what's in them",
    }


def make(root=ROOT):
    if run("git", "status", "--porcelain", "--", ".", f":!{RELEASES}", cwd=root):
        raise SystemExit("There are changes that aren't saved in Git. Nothing was written.")
    folder = root / RELEASES / version(root)
    if folder.exists():
        raise SystemExit(f"{folder} exists. A version is published once. Nothing was written.")
    names = tracked(root)
    written = {"inventory.cdx.json": inventory(root), "build-record.json": record(root, names)}
    folder.mkdir(parents=True)
    for name, value in written.items():
        (folder / name).write_text(json.dumps(value, indent=1, ensure_ascii=False) + "\n")
    all_sums = sums(root, names) + "".join(f"{digest(folder / n)}  {RELEASES}{version(root)}/{n}\n" for n in sorted(written))
    (folder / "SHA256SUMS").write_text(all_sums)
    print(f"wrote {folder}. Its code is {digest(folder / 'SHA256SUMS')}")


def check(root=ROOT):
    file = root / RELEASES / version(root) / "SHA256SUMS"
    if not file.exists():
        raise SystemExit(f"Version {version(root)} has no list of checksums, so it isn't a published version. Get one that has a tag.")
    listed = read_sums(file.read_text())
    wrong = [n for n, expected in listed.items() if (root / n).is_symlink() or not (root / n).is_file() or digest(root / n) != expected]
    # A file that nobody published could be built into an image all the same.
    there = {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file() or p.is_symlink()}
    ours = (".git/", RELEASES, "target/", "fuzz/target/")
    extra = sorted(n for n in there - set(listed) if n != ".git" and not n.startswith(ours) and "/__pycache__/" not in f"/{n}")
    for name in wrong[:20]:
        print("changed or missing:", name)
    for name in extra[:20]:
        print("not in the published version:", name)
    if wrong or extra:
        raise SystemExit(f"This copy isn't what was published: {len(wrong)} changed or missing, {len(extra)} extra. Don't build it. Get the version again.")
    print(f"All {len(listed)} files are what was published as version {version(root)}.")
    print("Now compare this code with whoever supplied Brigalow to you, by phone or another way you trust:")
    print(digest(file))


def built(images, output, root=ROOT):
    output.mkdir(parents=True, exist_ok=True)
    made = []
    for image in images:
        if not re.search(r"@sha256:[0-9a-f]{64}$", image):
            raise SystemExit(f"{image}: name the exact image, with @sha256: and its digest. A tag can point at another one tomorrow.")
        name = re.sub(r"[^A-Za-z0-9.-]+", "-", image.split("@")[0].rsplit("/", 1)[-1])
        file = output / f"{name}.cdx.json"
        subprocess.run(["syft", "scan", f"registry:{image}", "--quiet", "--output", f"cyclonedx-json={file}"], check=True)
        parts = len(json.loads(file.read_text()).get("components", []))
        if not parts:
            raise SystemExit(f"Syft found nothing in {image}, which can't be right. Don't rely on {file}.")
        made.append({"image": image, "inventory": file.name, "sha256": digest(file), "components": parts})
    result = {"signed": False, "version": version(root), "source_commit": run("git", "rev-parse", "HEAD", cwd=root),
              "made": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "syft": run("syft", "--version"), "images": made}
    (output / "images.json").write_text(json.dumps(result, indent=1) + "\n")
    for one in made:
        print(f"{one['components']} parts in {one['image'].split('@')[0]}: {output / one['inventory']}")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    what = p.add_subparsers(dest="what", required=True)
    what.add_parser("make")
    what.add_parser("check")
    b = what.add_parser("built")
    b.add_argument("images", nargs="+")
    b.add_argument("--output", type=pathlib.Path, default=pathlib.Path("image-inventory"))
    a = p.parse_args()
    if a.what == "built":
        built(a.images, a.output)
    else:
        {"make": make, "check": check}[a.what]()
