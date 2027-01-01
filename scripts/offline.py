#!/usr/bin/env python3
"""Carries Brigalow to a network without internet access.

On a computer with internet access and Docker, in a fresh clone that you've checked:
  python3 scripts/offline.py pack --context NAME --output FOLDER

Take that folder across. This file travels in it too, so check it with something else first, inside the folder:
  sha256sum SHA256SUMS                    compare this code with the one from `pack`, by another route
  sha256sum --check --strict SHA256SUMS   this file is one of those it checks
Only then, with Docker and your own registry:
  python3 -I offline.py check .
  python3 -I offline.py load . --context NAME --registry registry.example:5000

`pack` builds both images, adds the web proxy's image and the whole source with every document, and writes a checksum for
each file. `check` also finds files that were added, and needs only Python. `load` checks again, then puts the images in your
registry and says what to call them. Nobody has signed any of it.
"""
import argparse
import datetime
import hashlib
import json
import pathlib
import re
import shutil
import subprocess
import sys

NAMES = ("brigalow", "brigalow-sandbox", "brigalow-proxy")


def run(*command, cwd=None):
    return subprocess.run(command, cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def show(*command, cwd=None):
    """For what takes minutes, so that people see it move."""
    subprocess.run(command, cwd=cwd, check=True)


def digest(path):
    found = hashlib.sha256()
    with open(path, "rb") as file:
        while block := file.read(1 << 20):
            found.update(block)
    return found.hexdigest()


def proxy_image(root):
    """The exact one that deploy/production uses."""
    return re.search(r"nginxinc/nginx-unprivileged:\S+@sha256:[0-9a-f]{64}", (root / "deploy/production/compose.yml").read_text())[0]


def pack(a):
    root = pathlib.Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root / "scripts"))
    sys.dont_write_bytecode = True  # A file that Python leaves behind isn't in the published version either.
    import release_files
    if a.not_published:
        print("This isn't checked against a published version, so only use it to try things out.")
    else:
        release_files.check(root)
    version, commit = release_files.version(root), run("git", "rev-parse", "HEAD", cwd=root)
    a.output.mkdir(parents=True)  # It stops if the folder is there, so that nothing old ends up in it.
    docker = ("docker", "--context", a.context)
    platform = ("--platform", a.platform)
    if a.app_image:
        show(*docker, "tag", a.app_image, f"brigalow:{version}")
    else:
        show(*docker, "build", *platform, "--target", "production", "--build-arg", f"COMMIT={commit}", "-t", f"brigalow:{version}", ".", cwd=root)
    show(*docker, "build", *platform, "-t", f"brigalow-sandbox:{version}", "deploy/sandbox", cwd=root)
    proxy = proxy_image(root)
    # The original is for many kinds of computer at once. Saved as it is, its digest names parts that aren't in the folder.
    subprocess.run([*docker, "build", "--quiet", "--pull", *platform, "-t", f"brigalow-proxy:{version}", "-"], input=f"FROM {proxy}\n", text=True, check=True)
    images = []
    for name in NAMES:
        file = f"{name}.tar"
        about = json.loads(run(*docker, "image", "inspect", f"{name}:{version}"))[0]
        if f"{about['Os']}/{about['Architecture']}" != a.platform:
            raise SystemExit(f"{name} is for {about['Os']}/{about['Architecture']}, and --platform says {a.platform}.")
        show(*docker, "save", "-o", str(a.output / file), f"{name}:{version}")
        if a.inventory:
            show("syft", "scan", f"docker-archive:{a.output / file}", "--quiet", "--output", f"cyclonedx-json={a.output / name}.cdx.json")
        images.append({"name": name, "tag": version, "file": file})
    show("git", "archive", "--format=tar.gz", f"--prefix=brigalow-{version}/", "-o", str(a.output.resolve() / "source.tar.gz"), "HEAD", cwd=root)
    shutil.copyfile(__file__, a.output / "offline.py")
    about = {"signed": False, "version": version, "commit": commit, "published": not a.not_published, "platform": a.platform,
             "made": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "images": images,
             "own_app_image": bool(a.app_image), "proxy": proxy}
    (a.output / "bundle.json").write_text(json.dumps(about, indent=1) + "\n")
    names = sorted(p.name for p in a.output.iterdir())
    (a.output / "SHA256SUMS").write_text("".join(f"{digest(a.output / n)}  {n}\n" for n in names))
    print(f"\nWrote {a.output}, for {a.platform}. Take the whole folder across.")
    print("The list of known malware is from today. Pack a new folder at least each month.")
    print("Compare this code on the other side, by phone or another way you trust. `sha256sum SHA256SUMS` gives it there:")
    print(digest(a.output / "SHA256SUMS"))


def check(folder):
    listed = {}
    for line in (folder / "SHA256SUMS").read_text().splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._-]*)", line)
        if not match or match[2] in listed:
            raise SystemExit(f"SHA256SUMS has a line that can't be right: {line[:80]!r}")
        listed[match[2]] = match[1]
    there = {p.name for p in folder.iterdir()} - {"SHA256SUMS"}
    wrong = sorted(n for n, expected in listed.items() if (folder / n).is_symlink() or not (folder / n).is_file() or digest(folder / n) != expected)
    extra = sorted(there - set(listed))
    for name in wrong:
        print("changed or missing:", name)
    for name in extra:
        print("wasn't packed:", name)
    if wrong or extra:
        raise SystemExit("This isn't the folder that was packed. Don't use it. Copy it again.")
    about = json.loads((folder / "bundle.json").read_text())
    print(f"All {len(listed)} files are what was packed: Brigalow {about['version']}, for {about['platform']}, on {about['made'][:10]}.")
    if not about["published"]:
        print("It was packed from a copy that isn't a published version, so only use it to try things out.")
    return about


def load(folder, context, registry):
    about = check(folder)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*(:[0-9]{1,5})?(/[a-z0-9._-]+)*", registry):
        raise SystemExit("--registry is a name such as registry.example:5000, without https://.")
    docker = ("docker", "--context", context)
    exact = {}
    for image in about["images"]:
        if image["name"] not in NAMES or image["file"] != f"{image['name']}.tar":
            raise SystemExit("bundle.json names an image that this doesn't know.")
        ours, theirs = f"{image['name']}:{image['tag']}", f"{registry}/{image['name']}:{image['tag']}"
        show(*docker, "load", "--quiet", "-i", str(folder / image["file"]))
        show(*docker, "tag", ours, theirs)
        if subprocess.run([*docker, "push", "--quiet", theirs]).returncode:
            raise SystemExit(f"{registry} didn't take {image['name']}. If it needs a sign-in, run: docker --context {context} login {registry}. Then run this again.")
        found = json.loads(run(*docker, "image", "inspect", theirs))[0].get("RepoDigests") or []
        mine = [d for d in found if d.startswith(f"{registry}/{image['name']}@sha256:")]
        if len(mine) != 1:
            raise SystemExit(f"The registry didn't give one digest for {theirs}. Look at it there.")
        # Your servers will ask for it by this name, so the registry has to know it.
        show(*docker, "pull", "--quiet", mine[0])
        exact[image["name"]] = mine[0]
    print("\nThe images are in your registry. These are their exact names:\n")
    print(f"export BRIGALOW_IMAGE={exact['brigalow']}")
    print(f"export BRIGALOW_PROXY_IMAGE={exact['brigalow-proxy']}")
    print(f"export BRIGALOW_SANDBOX_IMAGE={exact['brigalow-sandbox']}")
    return exact


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    what = p.add_subparsers(dest="what", required=True)
    one = what.add_parser("pack")
    one.add_argument("--context", required=True, help="the Docker context to build with")
    one.add_argument("--output", required=True, type=pathlib.Path, help="a folder that doesn't exist yet")
    one.add_argument("--platform", default="linux/amd64", help="of the servers it's for; linux/amd64 if you leave it out")
    one.add_argument("--app-image", help="your own image, made from Brigalow's with your HSM maker's module, instead of building one")
    one.add_argument("--inventory", action="store_true", help="also list what's in each image, with Syft")
    one.add_argument("--not-published", action="store_true", help="to try this with a copy that isn't a published version")
    two = what.add_parser("check")
    two.add_argument("folder", type=pathlib.Path)
    three = what.add_parser("load")
    three.add_argument("folder", type=pathlib.Path)
    three.add_argument("--context", required=True)
    three.add_argument("--registry", required=True, help="where your servers get images from")
    a = p.parse_args()
    if a.what == "pack":
        pack(a)
    elif a.what == "check":
        check(a.folder)
    else:
        load(a.folder, a.context, a.registry)
