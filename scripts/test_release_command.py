#!/usr/bin/env python3
"""Tests release.py on a throwaway copy of this source that's ready to publish, with stand-ins for Docker, Syft and brig.

The keys are made for each run. The stand-in for brig signs with OpenSSL. crates/brig/tests/release.rs does it with
Brigalow's own code, and crates/brigalow-server/tests/identity.rs with `brig sign` and a server.
"""
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

import release_files
from test_offline import DOCKER
from test_release_files import git

SYFT = f"""#!{sys.executable}
import pathlib, sys
pathlib.Path(sys.argv[-1].split("=", 1)[1]).write_text('{{"components": []}}')
"""
BRIG = f"""#!{sys.executable}
import os, subprocess, sys
words = sys.argv[1:]
if words[0] == "verify":
    print(os.environ["BRIG_SAYS"])
    sys.exit()
assert words[0] == "sign" and words[words.index("--format") + 1] == "cms", words
who = os.environ["SIGNS_AS"]
subprocess.run(["openssl", "cms", "-sign", "-binary", "-outform", "DER", "-md", "sha256", "-in", words[-1], "-signer", who + ".pem",
                "-inkey", who + ".key", "-out", words[words.index("--output") + 1]], check=True)
"""
LEAF = "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\n"


def openssl(*words, cwd):
    return subprocess.run(["openssl", *words], cwd=cwd, check=True, capture_output=True, text=True).stdout


def authority(at, name):
    openssl("req", "-x509", "-newkey", "rsa:3072", "-nodes", "-keyout", f"{name}.key", "-out", f"{name}.pem", "-days", "5", "-subj", f"/CN=Test {name}",
            "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign", cwd=at)
    for file, text in ((f"{name}.index", ""), (f"{name}.serial", "01\n"), (f"{name}.cnf", f"[ca]\ndefault_ca=it\n[it]\ndatabase={name}.index\nserial={name}.serial\n"
                       "new_certs_dir=.\ndefault_md=sha256\npolicy=any\nunique_subject=no\n[any]\ncommonName=supplied\n")):
        (at / file).write_text(text)


def publisher(at, name, issuer, ends="20991231235959Z"):
    (at / "leaf.ext").write_text(LEAF)
    openssl("req", "-new", "-newkey", "rsa:3072", "-nodes", "-keyout", f"{name}.key", "-out", f"{name}.csr", "-subj", f"/CN=Test {name}", cwd=at)
    openssl("ca", "-batch", "-notext", "-config", f"{issuer}.cnf", "-cert", f"{issuer}.pem", "-keyfile", f"{issuer}.key", "-in", f"{name}.csr", "-out", f"{name}.pem",
            "-startdate", "20260101000000Z", "-enddate", ends, "-extfile", "leaf.ext", cwd=at)


class Release(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        place = tempfile.TemporaryDirectory()
        cls.addClassCleanup(place.cleanup)
        cls.at = at = pathlib.Path(place.name).resolve()
        cls.source = at / "copy"
        names = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=release_files.ROOT, check=True, capture_output=True, text=True).stdout
        cls.version = version = release_files.version()
        for name in filter(None, names.split("\0")):
            # Nothing here looks at pictures or finished documents, and they're nearly all of the size.
            if name.endswith((".png", ".pdf", ".docx", ".mp4", ".gif", ".jpg", ".wav", ".mp3")):
                continue
            if (release_files.ROOT / name).is_file() and not name.startswith(f"{release_files.RELEASES}{version}/"):
                (cls.source / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(release_files.ROOT / name, cls.source / name)
        # What the last commit before a release does.
        common = json.loads((cls.source / "docs/documents/documents.json").read_text())["common"]
        released, cls.date = common["released"], common["date"]
        cls.replace("docs/documents/documents.json", f'"released": "{released}"', f'"released": "{version}"')
        cls.replace("docs/changes.md", f"| {version} | Not published yet |", f"| {version} | {cls.date} |")
        for guide in ("docs/guides/azure-setup.md", "docs/documents/source/procedures/01-sops.md"):
            cls.replace(guide, f"git checkout v{released}", f"git checkout v{version}")
        git(cls.source, "init", "-q")
        git(cls.source, "add", "-A")
        git(cls.source, "commit", "-q", "-m", "Everything")
        subprocess.run([sys.executable, "-B", "scripts/release_files.py", "make"], cwd=cls.source, check=True, capture_output=True)
        git(cls.source, "add", "-A")
        git(cls.source, "commit", "-q", "-m", "Release files")
        cls.ready = git(cls.source, "rev-parse", "HEAD").strip()
        (at / "bin").mkdir()
        for name, text in (("docker", DOCKER), ("syft", SYFT), ("brig", BRIG)):
            (at / "bin" / name).write_text(text)
            (at / "bin" / name).chmod(0o755)
        cls.keys = at / "keys"
        cls.keys.mkdir()
        authority(cls.keys, "root")
        authority(cls.keys, "stranger-root")
        publisher(cls.keys, "publisher", "root")
        publisher(cls.keys, "colleague", "root")
        publisher(cls.keys, "stranger", "stranger-root")
        publisher(cls.keys, "expired", "root", ends="20260601000000Z")
        # A computer that trusts the stranger's authority, like one that trusts every public one.
        (cls.keys / "trusted").mkdir()
        name = openssl("x509", "-hash", "-noout", "-in", "stranger-root.pem", cwd=cls.keys).strip()
        shutil.copyfile(cls.keys / "stranger-root.pem", cls.keys / "trusted" / f"{name}.0")

    @classmethod
    def replace(cls, name, before, after):
        file = cls.source / name
        text = file.read_text()
        assert before in text or after in text, f"{name} has no {before!r}"
        file.write_text(text.replace(before, after))

    def setUp(self):
        for tag in git(self.source, "tag").split():
            git(self.source, "tag", "--delete", tag)
        git(self.source, "reset", "-q", "--hard", self.ready)
        git(self.source, "clean", "-qfdx")
        place = tempfile.TemporaryDirectory(dir=self.at)
        self.addCleanup(place.cleanup)
        self.to = pathlib.Path(place.name)
        self.folder, self.signature, self.asked = self.to / "packed", self.to / "SHA256SUMS.p7s", self.to / "asked"
        self.env = {**os.environ, "PATH": f"{self.at / 'bin'}:{os.environ['PATH']}", "ASKED": str(self.asked), "SSL_CERT_DIR": str(self.keys / "trusted")}

    def release(self, *words, fine=True):
        before = git(self.source, "for-each-ref"), git(self.source, "rev-parse", "HEAD")
        done = subprocess.run([sys.executable, "scripts/release.py", "--output", str(self.folder), *words], cwd=self.source, env=self.env, capture_output=True, text=True)
        said = done.stdout + done.stderr
        self.assertEqual(done.returncode == 0, fine, said)
        self.assertNotIn("Traceback", said)
        # Whatever happens, no tag, no commit, and no file that a check of the source would find.
        self.assertEqual(before, (git(self.source, "for-each-ref"), git(self.source, "rev-parse", "HEAD")))
        self.assertEqual(list(self.source.glob("scripts/__pycache__")), [])
        return said

    def fingerprint(self, name="publisher"):
        return openssl("x509", "-in", f"{name}.pem", "-noout", "-fingerprint", "-sha256", cwd=self.keys).strip().split("=")[1]

    def check(self, fine=True, root="root.pem", signer="publisher"):
        return self.release("--root", str(self.keys / root), "--signer", self.fingerprint(signer), fine=fine)

    def sign(self, who="publisher"):
        self.signature.unlink(missing_ok=True)
        command = self.release("--server", "https://signing.example", "--org", "o", "--project", "p", "--policy", "a policy")
        line = next(x for x in command.splitlines() if x.strip().startswith("brig sign"))
        subprocess.run(["sh", "-c", line], env={**self.env, "SIGNS_AS": str(self.keys / who)}, check=True)
        return line.strip()

    def test_it_only_looks_unless_you_ask_for_more(self):
        said = self.release()
        self.assertIn("Nothing was done", said)
        self.assertIn("scripts/offline.py pack", said)
        self.assertEqual(list(self.to.iterdir()), [])
        self.assertIn("needs --context", self.release("--pack", fine=False))
        self.assertEqual(list(self.to.iterdir()), [])

    def test_a_version_is_packed_signed_and_checked(self):
        said = self.release("--pack", "--context", "here")
        self.assertIn("nobody has signed it", said)
        self.assertTrue((self.folder / "brigalow-sandbox.cdx.json").is_file())
        self.assertEqual(self.sign(), f"brig sign --server https://signing.example --org o --project p --policy 'a policy' --format cms --output {self.signature} {self.folder / 'SHA256SUMS'}")
        said = self.check()
        for words in ("Test publisher", "Nothing is published", f"git tag --annotate v{self.version}", self.ready, self.fingerprint().replace(":", "").lower(), "There's no timestamp"):
            self.assertIn(words, said)
        # Nothing was packed twice, and Docker was never asked to send anything.
        asked = [json.loads(line)[2:] for line in self.asked.read_text().splitlines()]
        self.assertEqual(len([w for w in asked if w[0] == "save"]), 3)
        self.assertNotIn("push", {w[0] for w in asked})
        # So one signature covers the source as well, and a clone can be compared with it.
        name = f"docs/releases/{self.version}/SHA256SUMS"
        inside = subprocess.run(["tar", "-xzOf", self.folder / "source.tar.gz", f"brigalow-{self.version}/{name}"], check=True, capture_output=True).stdout
        self.assertEqual(inside, (self.source / name).read_bytes())
        self.assertIn("add --root and --signer", self.release(fine=False))
        # brig writes a fingerprint with colons and capitals, as OpenSSL does.
        with_brig = ("--root", str(self.keys / "root.pem"), "--signer", self.fingerprint(), "--brig", "brig")
        self.env["BRIG_SAYS"] = json.dumps({"verified": True, "cert_sha256_hex": self.fingerprint()})
        self.assertIn("brig accepts it too", self.release(*with_brig))
        self.env["BRIG_SAYS"] = json.dumps({"verified": True, "cert_sha256_hex": self.fingerprint("colleague")})
        self.assertIn("and brig doesn't", self.release(*with_brig, fine=False))

        # A file that changed, and then a list that was changed to match it.
        file, listed = self.folder / "brigalow.tar", self.folder / "SHA256SUMS"
        before = file.read_bytes(), listed.read_bytes()
        file.write_bytes(b"another")
        self.assertIn("changed or missing: brigalow.tar", self.check(fine=False))
        listed.write_text(listed.read_text().replace(re.search(r"(\S+)  brigalow\.tar", listed.read_text())[1], release_files.digest(file)))
        self.assertIn("The signature isn't right", self.check(fine=False))
        file.write_bytes(before[0])
        listed.write_bytes(before[1])

        # Everyone else. OpenSSL by itself accepts a colleague, and on this computer a stranger too.
        for who, words in (("colleague", "Somebody else signed this"), ("stranger", "The signature isn't right"), ("expired", "certificate has expired")):
            with self.subTest(who):
                self.sign(who)
                said = self.check(fine=False, signer=who if who == "expired" else "publisher")
                self.assertIn(words, said)
                self.assertNotIn("git tag", said)
        self.sign()
        (self.keys / "both.pem").write_text((self.keys / "root.pem").read_text() + (self.keys / "root.key").read_text())
        self.assertIn("has a private key in it", self.check(fine=False, root="both.pem"))
        self.assertIn("64 letters and digits", self.release("--root", str(self.keys / "root.pem"), "--signer", "ab:cd", fine=False))
        self.check()

        # The source moved on after it was packed.
        git(self.source, "commit", "-q", "--allow-empty", "-m", "More")
        self.assertIn("names another commit", self.check(fine=False))

    def test_a_version_that_is_not_ready_is_never_packed(self):
        def unsaved(): (self.source / "README.md").write_text("another")
        def added(): (self.source / "new.txt").write_text("")
        def ignored(): (self.source / "target").mkdir(); (self.source / "target/x").write_text("")
        def server(): self.replace("crates/brigalow-server/src/lib.rs", f'"{self.version}"', '"9.9"')
        def guide(): self.replace("docs/guides/azure-setup.md", f"git checkout v{self.version}", "git checkout v1.1")
        def waits(): self.replace("docs/changes.md", f"| {self.version} | {self.date} |", f"| {self.version} | Not published yet |")
        def no_row(): self.replace("docs/changes.md", f"| {self.version} |", "| 9.9 |")
        def chart(): self.replace("deploy/helm/brigalow/Chart.yaml", "appVersion:", 'appVersion: "9.9" #')
        def no_files(): shutil.rmtree(self.source / "docs/releases" / self.version)
        def tagged(): git(self.source, "tag", f"v{self.version}")
        for change, words in ((unsaved, "aren't saved in Git, such as README.md"), (added, "such as new.txt"), (ignored, "isn't what was published"),
                              (server, "lib.rs says 9.9"), (guide, "says 1.1"), (waits, "isn't published yet. Give it its date"), (no_row, f"no row for {self.version}"),
                              (chart, "own number isn't the same everywhere"), (no_files, "release_files.py make"), (tagged, "tag v")):
            with self.subTest(change.__name__):
                git(self.source, "reset", "-q", "--hard", self.ready)
                git(self.source, "clean", "-qfdx")
                change()
                if change not in (unsaved, added, ignored, tagged):
                    git(self.source, "commit", "-q", "-a", "-m", "A mistake")
                said = self.release("--pack", "--context", "here", fine=False)
                self.assertIn(words, said)
                self.assertIn("Nothing was done", said)
                self.assertEqual(list(self.to.iterdir()), [])

    def test_a_folder_from_another_commit_or_without_lists_is_refused(self):
        self.release("--pack", "--context", "here")
        about = json.loads((self.folder / "bundle.json").read_text())

        def again(**other):
            (self.folder / "bundle.json").write_text(json.dumps({**about, **other}))
            names = sorted(p.name for p in self.folder.iterdir() if p.name != "SHA256SUMS")
            (self.folder / "SHA256SUMS").write_text("".join(f"{release_files.digest(self.folder / n)}  {n}\n" for n in names))
        for other in ({"commit": "0" * 40}, {"version": "1.1"}, {"published": False}):
            again(**other)
            self.assertIn("was packed from something else", self.release(fine=False))
        (self.folder / "brigalow.cdx.json").unlink()
        again()
        self.assertIn("has no brigalow.cdx.json", self.release(fine=False))
        (self.folder / "SHA256SUMS").unlink()
        self.assertIn("packing didn't finish", self.release(fine=False))


if __name__ == "__main__":
    unittest.main()
