#!/usr/bin/env python3
"""Tests release_files.py on a throwaway copy of this source."""
import contextlib
import io
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import release_files as r


def git(root, *command):
    me = ("-c", "user.name=Test", "-c", "user.email=test@example.test", "-c", "commit.gpgsign=false")
    return subprocess.run(["git", *me, *command], cwd=root, check=True, capture_output=True, text=True).stdout


class ReleaseFiles(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.place = tempfile.TemporaryDirectory()
        cls.root = pathlib.Path(cls.place.name) / "copy"
        # What's being tested, saved or not, and nothing else that happens to be in the folder.
        names = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=r.ROOT, check=True, capture_output=True, text=True).stdout
        for name in filter(None, names.split("\0")):
            if (r.ROOT / name).is_file() and not name.startswith(f"{r.RELEASES}{r.version()}/"):
                (cls.root / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(r.ROOT / name, cls.root / name)
        git(cls.root, "init", "-q")
        git(cls.root, "add", "-A")
        git(cls.root, "commit", "-q", "-m", "Everything")
        cls.said = io.StringIO()
        with contextlib.redirect_stdout(cls.said):
            r.make(cls.root)
        cls.folder = cls.root / r.RELEASES / r.version(cls.root)

    @classmethod
    def tearDownClass(cls):
        cls.place.cleanup()

    def check(self):
        said = io.StringIO()
        with contextlib.redirect_stdout(said):
            try:
                r.check(self.root)
            except SystemExit as error:
                return str(error), said.getvalue()
        return None, said.getvalue()

    def test_a_copy_that_nobody_touched_is_right_and_gives_the_code_to_compare(self):
        wrong, said = self.check()
        self.assertIsNone(wrong, said)
        code = r.digest(self.folder / "SHA256SUMS")
        self.assertIn(code, said)
        self.assertIn(code, self.said.getvalue())
        # Anyone can do it without this program.
        if tool := shutil.which("sha256sum"):
            file = self.folder / "SHA256SUMS"
            subprocess.run([tool, "--check", "--quiet", str(file)], cwd=self.root, check=True)

    def test_a_changed_missing_or_added_file_is_found(self):
        file = self.root / "crates/brigalow-server/src/web.rs"
        before = file.read_bytes()
        for change, words in ((lambda: file.write_bytes(before + b"\n"), "changed or missing: crates/brigalow-server/src/web.rs"), (file.unlink, "1 changed or missing")):
            change()
            wrong, said = self.check()
            self.assertIn(words, f"{wrong} {said}")
            file.write_bytes(before)
        # Some of these are in .gitignore, so Git doesn't mention them.
        for name in ("crates/brigalow-server/build.rs", ".cargo/config.toml", "deploy/azure/__pycache__/pipelines.cpython-313.pyc", "target/x", f"{r.RELEASES}{r.version()}/more", "session.txt"):
            extra = self.root / name
            new = not extra.parent.exists()
            extra.parent.mkdir(exist_ok=True)
            extra.write_text("fn main() {}")
            wrong, said = self.check()
            self.assertIn(f"not in the published version: {name}", said)
            self.assertIn("1 extra", wrong)
            extra.unlink()
            if new:
                extra.parent.rmdir()
        self.assertIsNone(self.check()[0])

    def test_checking_a_copy_runs_nothing_else_that_is_in_it(self):
        planted = []
        for name in ("json.py", "hashlib.py", "notices.py"):
            file = self.root / "scripts" / name
            before = file.read_bytes() if file.exists() else None
            planted.append((file, before))
            file.write_text("raise SystemExit('this ran')")
        command = [sys.executable, "-I", "-B", "scripts/release_files.py", "check"]
        answer = subprocess.run(command, cwd=self.root, capture_output=True, text=True)
        for file, before in planted:
            file.write_bytes(before) if before is not None else file.unlink()
        self.assertNotIn("this ran", answer.stdout + answer.stderr)
        self.assertIn("1 changed or missing, 2 extra", answer.stderr)
        answer = subprocess.run(command, cwd=self.root, capture_output=True, text=True)
        self.assertEqual(answer.returncode, 0, answer.stdout + answer.stderr)

    def test_a_clone_on_windows_keeps_every_byte(self):
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "Publish")
        clone = pathlib.Path(self.place.name) / "clone"
        git(self.root, "-c", "core.autocrlf=true", "clone", "-q", ".", str(clone))
        with contextlib.redirect_stdout(io.StringIO()):
            r.check(clone)
        git(self.root, "reset", "-q", "--soft", "HEAD~1")

    def test_the_inventory_and_the_record_are_covered_by_the_checksums(self):
        for name in ("inventory.cdx.json", "build-record.json"):
            file = self.folder / name
            before = file.read_bytes()
            file.write_bytes(before.replace(b"1", b"2", 1))
            self.assertIn("1 changed or missing", self.check()[0])
            file.write_bytes(before)

    def test_a_list_cannot_point_outside_the_source(self):
        good = "0" * 64
        for line in (f"{good}  ../secret", f"{good}  /etc/passwd", "short  file", f"{good}  a\n{good}  a"):
            with self.assertRaises(SystemExit):
                r.read_sums(line)

    def test_a_version_is_only_published_once_and_only_when_saved(self):
        with self.assertRaisesRegex(SystemExit, "published once"):
            r.make(self.root)
        file = self.root / "README.md"
        before = file.read_bytes()
        file.write_bytes(before + b"\n")
        with self.assertRaisesRegex(SystemExit, "aren't saved"):
            r.make(self.root)
        file.write_bytes(before)

    def test_the_inventory_has_everything_with_its_checksum(self):
        found = json.loads((self.folder / "inventory.cdx.json").read_text())
        self.assertEqual((found["bomFormat"], found["specVersion"], found["metadata"]["component"]["version"]), ("CycloneDX", "1.6", r.version(self.root)))
        parts = {p["name"]: p for p in found["components"]}
        for name in ("rustls", "sha2", "htmx", "debian", "rust", "PowerShell for Linux (x64)", "docker.io/library/postgres"):
            self.assertIn(name, parts)
        libraries = [p for p in found["components"] if "purl" in p]
        self.assertGreater(len(libraries), 200)
        self.assertTrue(all(re.fullmatch("[0-9a-f]{64}", p["hashes"][0]["content"]) for p in libraries))
        self.assertFalse([p["name"] for p in found["components"] for one in p.get("licenses", []) if "/" in one["expression"]])
        references = [p["bom-ref"] for p in libraries]
        self.assertEqual(len(references), len(set(references)))
        # Tests and build tools aren't in what runs.
        self.assertNotIn("tempfile", parts)

    def test_the_record_says_that_nobody_signed_it_and_what_is_not_fixed(self):
        record = json.loads((self.folder / "build-record.json").read_text())
        self.assertIs(record["signed"], False)
        self.assertEqual(record["commit_before_these_files"], git(self.root, "rev-parse", "HEAD").strip())
        loose = [i["name"] for i in record["base_images"] if not i["digest"]]
        self.assertEqual(loose, ["mcr.microsoft.com/windows/servercore:ltsc2022"])
        self.assertEqual(len(record["not_pinned"]), 2)

    def test_a_port_is_not_a_tag(self):
        self.assertEqual(r.split_tag("registry.example:5000/a/b"), ("registry.example:5000/a/b", ""))
        self.assertEqual(r.split_tag("registry.example:5000/a/b:1"), ("registry.example:5000/a/b", "1"))

    def test_two_images_with_one_name_get_a_list_each(self):
        def syft(command, **_):
            pathlib.Path(command[-1].split("=", 1)[1]).write_text(json.dumps({"components": [{"name": command[2]}]}))
        out = pathlib.Path(self.place.name) / "lists"
        images = [f"registry.example/brigalow-sandbox@sha256:{c * 64}" for c in "ab"]
        with mock.patch.object(r.subprocess, "run", syft), mock.patch.object(r, "run", lambda *_, **__: "x"), contextlib.redirect_stdout(io.StringIO()):
            r.built(images, out, self.root)
        made = json.loads((out / "images.json").read_text())["images"]
        self.assertEqual(len({m["inventory"] for m in made}), 2)
        self.assertTrue(all(r.digest(out / m["inventory"]) == m["sha256"] for m in made))

    def test_an_image_has_to_be_named_exactly(self):
        with self.assertRaisesRegex(SystemExit, "@sha256"):
            r.built(["registry.example/brigalow:1"], pathlib.Path(self.place.name) / "out", self.root)


if __name__ == "__main__":
    unittest.main()
