#!/usr/bin/env python3
"""For whoever publishes a version: says whether it's ready, packs it, and checks the signature that somebody makes.

python3 scripts/release.py --context NAME --output FOLDER            looks, and changes nothing
python3 scripts/release.py --context NAME --output FOLDER --pack     packs it, and prints the command that signs it
python3 scripts/release.py --output FOLDER --root FILE --signer FINGERPRINT    after signing: checks it, and says what's left

It never signs, tags, pushes or publishes, and never needs a private key. A person does those steps.
docs/assurance/releases.md has the whole procedure, and what the people who get a version do.
"""
import argparse
import json
import pathlib
import re
import shlex
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True  # A file that Python leaves behind isn't in the published version either.
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import offline  # noqa: E402
import release_files  # noqa: E402

GUIDES = ("docs/guides/azure-setup.md", "docs/documents/source/procedures/01-sops.md")


def git(*words):
    return subprocess.run(["git", *words], cwd=ROOT, capture_output=True, text=True)


def numbers():
    """Each place that says which version this is. The programs have a number of their own, until that's decided."""
    about = json.loads((ROOT / "docs/documents/documents.json").read_text())["common"]

    def found(file, pattern):
        match = re.search(pattern, (ROOT / file).read_text(), re.MULTILINE)
        return match[1] if match else "nothing"
    release = {
        "docs/documents/documents.json, version": about["version"],
        "docs/documents/documents.json, released": about["released"],
        "docs/documents/documents.json, the last in history": about["history"][-1][0],
        "crates/brigalow-server/src/lib.rs": found("crates/brigalow-server/src/lib.rs", r'^pub const VERSION: &str = "([^"]+)";'),
        "docs/changes.md, the first row": found("docs/changes.md", r"^\| ([0-9][0-9.]*) \|"),
    }
    for guide in GUIDES:
        for number in set(re.findall(r"git checkout v([0-9.]*[0-9])", (ROOT / guide).read_text())) or {"nothing"}:
            release[f"{guide}, git checkout v{number}"] = number
    programs = {
        "Cargo.toml": found("Cargo.toml", r'^version = "([^"]+)"'),
        "deploy/helm/brigalow/Chart.yaml, appVersion": found("deploy/helm/brigalow/Chart.yaml", r'^appVersion: "([^"]+)"'),
        "docs/documents/documents.json, describes": (re.search(r"Brigalow ([0-9.]*[0-9])", about["describes"]) or [None, "nothing"])[1],
    }
    return about["version"], release, programs


def look(version, output):
    """What stops this version from being published, and what's only worth knowing."""
    stops, notes = [], []
    _, release, programs = numbers()
    if changed := git("status", "--porcelain").stdout.splitlines():
        stops.append(f"There are changes that aren't saved in Git, such as {changed[0][3:]}.")
    stops += [f"{place} says {number}, and this is {version}." for place, number in release.items() if number != version]
    row = next((r for r in (ROOT / "docs/changes.md").read_text().splitlines() if r.startswith(f"| {version} |")), None)
    if row is None:
        stops.append(f"docs/changes.md has no row for {version}.")
    elif "| Not published yet |" in row:
        stops.append(f"docs/changes.md says that {version} isn't published yet. Give it its date.")
    if len(set(programs.values())) > 1:
        stops.append("The programs' own number isn't the same everywhere: " + ", ".join(f"{p} says {n}" for p, n in programs.items()) + ".")
    elif programs["Cargo.toml"] not in (version, f"{version}.0"):
        notes.append(f"The programs call themselves {programs['Cargo.toml']}, and this is {version}. See docs/decisions/0021-version-number.md.")
    folder = ROOT / release_files.RELEASES / version
    missing = [n for n in ("SHA256SUMS", "inventory.cdx.json", "build-record.json") if not (folder / n).is_file()]
    if missing:
        stops.append(f"{release_files.RELEASES}{version} doesn't have {', '.join(missing)}. Run `python3 scripts/release_files.py make` and commit what it writes.")
    else:
        try:
            release_files.check(ROOT)
        except SystemExit as error:
            stops.append(str(error))
        before = json.loads((folder / "build-record.json").read_text())["commit_before_these_files"]
        if git("rev-parse", "--verify", "--quiet", "HEAD^").stdout.strip() != before:
            stops.append("The build record names another commit than the one before this. Only the release files may come after it.")
    if git("tag", "--list", f"v{version}").stdout.strip():
        stops.append(f"There's a tag v{version} already. A version is published once.")
    if output.resolve().is_relative_to(ROOT):
        stops.append("--output is inside the source. Choose a folder outside it.")
    return stops, notes


def packed(folder, version, commit):
    """Whether this is the whole folder, from exactly this commit."""
    if not (folder / "SHA256SUMS").is_file():
        raise SystemExit(f"{folder} has no SHA256SUMS, so packing didn't finish. Delete that folder, and pack it again.")
    about = offline.check(folder)
    if (about["version"], about["commit"], about["published"]) != (version, commit, True):
        raise SystemExit(f"{folder} was packed from something else than version {version} at {commit}. Pack it again, into a new folder.")
    lists = [f"{name}.cdx.json" for name in offline.NAMES if not (folder / f"{name}.cdx.json").is_file()]
    if lists:
        raise SystemExit(f"{folder} has no {', '.join(lists)}. Pack it again with --inventory.")


def fingerprint(text):
    plain = re.sub(r"[:\s]", "", text).lower()
    if not re.fullmatch(r"[0-9a-f]{64}", plain):
        raise SystemExit("--signer is the SHA-256 fingerprint of the publisher's certificate: 64 letters and digits, with or without colons.")
    return plain


def signed_by(listed, signature, root, signer):
    """Checks the signature with OpenSSL, as somebody without Brigalow does. Returns whose it is."""
    with tempfile.TemporaryDirectory() as place:
        certificate = pathlib.Path(place) / "signer.pem"
        # Without the two -no options, OpenSSL also trusts every authority that this computer does.
        words = ["openssl", "cms", "-verify", "-binary", "-inform", "DER", "-in", str(signature), "-content", str(listed), "-CAfile", str(root),
                 "-no-CApath", "-no-CAstore", "-purpose", "any", "-signer", str(certificate), "-out", str(pathlib.Path(place) / "content")]
        done = subprocess.run(words, capture_output=True, text=True)
        if done.returncode:
            raise SystemExit(f"The signature isn't right. Don't publish this. OpenSSL says:\n{done.stderr.strip()}")
        about = offline.run("openssl", "x509", "-in", str(certificate), "-noout", "-subject", "-enddate", "-fingerprint", "-sha256")
    found = re.search(r"Fingerprint=([0-9A-F:]+)", about)[1]
    if fingerprint(found) != signer:
        # Anyone else with a certificate from the same authority gets this far.
        raise SystemExit(f"Somebody else signed this, with a certificate from the same authority. Don't publish it.\n{about}")
    return about


def signing_command(a, folder, signature):
    words = ["brig", "sign", "--server", a.server, "--org", a.org, "--project", a.project, "--policy", a.policy, "--format", "cms"]
    words += ["--ca-file", str(a.ca_file)] if a.ca_file else []
    return shlex.join([*words, "--output", str(signature), str(folder / "SHA256SUMS")])


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--output", required=True, type=pathlib.Path, help="the folder to pack, outside the source. The signature goes next to it")
    p.add_argument("--context", help="the Docker context to build with")
    p.add_argument("--platform", default="linux/amd64", help="of the servers it's for; linux/amd64 if you leave it out")
    p.add_argument("--pack", action="store_true", help="really pack the folder. Without this, it only looks")
    p.add_argument("--root", type=pathlib.Path, help="the publisher's root certificate, to check the signature with")
    p.add_argument("--signer", type=fingerprint, help="the SHA-256 fingerprint of the publisher's certificate")
    p.add_argument("--brig", help="also check the signature with this brig")
    for name, blank in (("server", "https://SERVER"), ("org", "ORGANISATION"), ("project", "PROJECT"), ("policy", "POLICY")):
        p.add_argument(f"--{name}", default=blank, help="for the signing command that it prints")
    p.add_argument("--ca-file", type=pathlib.Path, help="the same, if the server's certificate is from your own authority")
    a = p.parse_args()

    version, *_ = numbers()
    folder, signature = a.output, a.output.parent / "SHA256SUMS.p7s"
    print(f"Brigalow {version}\n")
    stops, notes = look(version, folder)
    tools = ["openssl"] if folder.exists() else ["openssl", "docker", "syft"]
    stops += [f"{tool} isn't on this computer." for tool in tools if not shutil.which(tool)]
    for note in notes:
        print("Worth knowing:", note)
    for stop in stops:
        print("Not ready:", stop)
    if stops:
        raise SystemExit("\nThis version isn't ready. Nothing was done.")
    print(f"Everything in the source is ready for {version}.\n")

    commit = git("rev-parse", "HEAD").stdout.strip()
    pack = [sys.executable, "scripts/offline.py", "pack", "--context", a.context or "CONTEXT", "--platform", a.platform, "--inventory", "--output", str(folder.resolve())]
    sign = signing_command(a, folder, signature)
    if not folder.exists():
        if signature.exists():
            raise SystemExit(f"{signature} is there already, and {folder} isn't. Choose a place with no older signature.")
        if not a.pack:
            print("With --pack, this would run:\n ", shlex.join(pack))
            print("Then somebody signs it with:\n ", sign)
            print("\nNothing was done.")
            return
        if not a.context:
            raise SystemExit("--pack needs --context, the Docker context to build with. Nothing was done.")
        subprocess.run(pack, cwd=ROOT, check=True)
    packed(folder, version, commit)
    if not signature.exists():
        print("\nIt's packed, and nobody has signed it. Whoever signs runs this, with BRIGALOW_TOKEN set:\n ", sign)
        print("\nThen run this again, with --root and --signer.")
        return
    if not a.root or not a.signer:
        raise SystemExit("There's a signature. To check it, add --root and --signer.")
    if b"PRIVATE KEY" in a.root.read_bytes():
        raise SystemExit("--root has a private key in it. Give the certificate only, and ask whether that key is still safe.")
    print("\n" + signed_by(folder / "SHA256SUMS", signature, a.root, a.signer))
    if a.brig:
        words = [a.brig, "verify", "--ca-file", str(a.root), "--signature", str(signature), "--json", str(folder / "SHA256SUMS")]
        done = subprocess.run(words, capture_output=True, text=True)
        if done.returncode or fingerprint(json.loads(done.stdout)["cert_sha256_hex"]) != a.signer:
            raise SystemExit(f"OpenSSL accepts the signature, and brig doesn't. Don't publish this.\n{done.stderr.strip()}")
        print("brig accepts it too.")
    stamp = pathlib.Path(f"{signature}.tsr")
    if not stamp.exists():
        print("There's no timestamp, so the signature stops counting on the date above.")
    else:
        print("There's a timestamp, and this doesn't check it. Without a good one, the signature stops counting on the date above.")
    print(f"""
The signature is right. Nothing is published. What's left is for a person:

1. On another computer, follow "Check a signed version" in docs/assurance/releases.md, with only these:
     {folder}
     {signature}{f'''
     {stamp}''' if stamp.exists() else ''}
     {a.root}
2. Check that every test passed for exactly this commit: {commit}
3. Get the owner's yes to publish {version}.
4. Only then, tag it and push the tag:
     git tag --annotate v{version} --message "Brigalow {version}" {commit}
     git push origin v{version}
5. Put the folder and the signature where people get them.
6. By another route, such as a phone call, give them the root certificate and these two:
     the signer's fingerprint  {a.signer}
     Git's code                {commit}""")


if __name__ == "__main__":
    main()
