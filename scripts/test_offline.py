#!/usr/bin/env python3
"""Tests for offline.py, with a stand-in for Docker. offline_install_test.py does the real thing."""
import contextlib
import io
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

import offline

# Says what was asked of it, and answers like Docker does.
DOCKER = f"""#!{sys.executable}
import json, os, pathlib, sys
words = sys.argv[1:]
with open(os.environ["ASKED"], "a") as log: log.write(json.dumps(words) + "\\n")
assert words[:2] == ["--context", "here"], words
if words[2:4] == ["image", "inspect"]:
    name = words[4]
    digests = [name.rpartition(":")[0] + "@sha256:" + "1" * 64] * int(os.environ.get("DIGESTS", "1"))
    print(json.dumps([{{"Os": "linux", "Architecture": "amd64", "RepoDigests": ["elsewhere/x@sha256:" + "2" * 64, *digests]}}]))
if words[2] == "push" and os.environ.get("REFUSES"): sys.exit(1)
if words[2] == "save": pathlib.Path(words[4]).write_bytes(words[5].encode())
"""


class Offline(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.at = pathlib.Path(folder.name)
        (self.at / "bin").mkdir()
        (self.at / "bin/docker").write_text(DOCKER)
        (self.at / "bin/docker").chmod(0o755)
        before = dict(os.environ)
        self.addCleanup(lambda: (os.environ.clear(), os.environ.update(before)))
        os.environ.update(PATH=f"{self.at / 'bin'}:{os.environ['PATH']}", ASKED=str(self.at / "asked"))

    def quietly(self, work, *words):
        said = io.StringIO()
        with contextlib.redirect_stdout(said):
            result = work(*words)
        return result, said.getvalue()

    def asked(self):
        return [json.loads(line)[2:] for line in (self.at / "asked").read_text().splitlines()]

    def packed(self, **other):
        import argparse
        chosen = {"context": "here", "output": self.at / "packed", "platform": "linux/amd64", "app_image": None, "inventory": False, "not_published": True}
        _, said = self.quietly(offline.pack, argparse.Namespace(**{**chosen, **other}))
        return self.at / "packed", said

    def test_what_was_packed_can_be_checked_and_loaded(self):
        folder, said = self.packed()
        self.assertEqual({p.name for p in folder.iterdir()}, {"brigalow.tar", "brigalow-sandbox.tar", "brigalow-proxy.tar", "source.tar.gz", "offline.py", "bundle.json", "SHA256SUMS"})
        about, again = self.quietly(offline.check, folder)
        self.assertEqual(said.splitlines()[-1], offline.digest(folder / "SHA256SUMS"))
        self.assertIn("only use it to try things out", again)
        exact, said = self.quietly(offline.load, folder, "here", "registry.example:5000")
        self.assertEqual(exact["brigalow"], "registry.example:5000/brigalow@sha256:" + "1" * 64)
        self.assertIn(f"export BRIGALOW_PROXY_IMAGE={exact['brigalow-proxy']}", said)
        self.assertIn(["pull", "--quiet", exact["brigalow-proxy"]], self.asked())
        self.assertIn(["push", "--quiet", f"registry.example:5000/brigalow-sandbox:{about['version']}"], self.asked())

    def test_it_takes_an_image_somebody_made_themselves(self):
        self.packed(app_image="example-hsm:1")
        builds = [words for words in self.asked() if words[0] == "build"]
        self.assertEqual([words[-1] for words in builds], ["deploy/sandbox", "-"])
        self.assertIn("example-hsm:1", [words[1] for words in self.asked() if words[0] == "tag"])

    def test_only_a_published_version_is_packed_by_itself(self):
        copy = self.at / "unpublished"
        root = pathlib.Path(offline.__file__).resolve().parents[1]
        subprocess.run(["git", "clone", "--quiet", "--depth", "1", root.as_uri(), copy], check=True)
        for name in ("offline.py", "release_files.py"):
            shutil.copyfile(root / "scripts" / name, copy / "scripts" / name)
        sys.path.insert(0, str(root / "scripts"))
        import release_files
        shutil.rmtree(copy / "docs/releases" / release_files.version(copy), ignore_errors=True)
        words = [sys.executable, "-B", "scripts/offline.py", "pack", "--context", "here", "--output", str(self.at / "packed")]
        done = subprocess.run(words, cwd=copy, capture_output=True, text=True)
        self.assertNotEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("isn't a published version", done.stdout + done.stderr)
        self.assertFalse((self.at / "packed").exists())

    def test_a_published_version_can_be_packed_as_the_guide_says(self):
        copy = self.at / "copy"
        root = pathlib.Path(offline.__file__).resolve().parents[1]
        subprocess.run(["git", "clone", "--quiet", "--depth", "1", root.as_uri(), copy], check=True)
        for name in ("offline.py", "release_files.py"):
            shutil.copyfile(root / "scripts" / name, copy / "scripts" / name)
        sys.path.insert(0, str(root / "scripts"))
        import release_files
        version = release_files.version(copy)
        listed = copy / "docs/releases" / version / "SHA256SUMS"
        listed.parent.mkdir(parents=True, exist_ok=True)
        own = listed.relative_to(copy).as_posix()
        listed.write_text(release_files.sums(copy, [n for n in release_files.tracked(copy) if n != own]))
        words = [sys.executable, "-B", "scripts/offline.py", "pack", "--context", "here", "--output", str(self.at / "packed")]
        done = subprocess.run(words, cwd=copy, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        about, said = self.quietly(offline.check, self.at / "packed")
        self.assertTrue(about["published"])
        self.assertNotIn("try things out", said)

    def test_an_image_for_other_servers_stops_it(self):
        with self.assertRaisesRegex(SystemExit, "is for linux/amd64, and --platform says linux/arm64"):
            self.packed(platform="linux/arm64")

    def test_a_folder_that_changed_is_never_loaded(self):
        def changed(f): (f / "brigalow.tar").write_text("another")
        def missing(f): (f / "source.tar.gz").unlink()
        def added(f): (f / "extra.py").write_text("")
        def linked(f): (f / "source.tar.gz").rename(self.at / "elsewhere"); (f / "source.tar.gz").symlink_to(self.at / "elsewhere")
        def outside(f): (f / "SHA256SUMS").write_text((f / "SHA256SUMS").read_text() + "0" * 64 + "  ../bundle.json\n")
        for change in (changed, missing, added, linked, outside):
            with self.subTest(change.__name__):
                folder, _ = self.packed(output=self.at / change.__name__)
                folder = self.at / change.__name__
                change(folder)
                (self.at / "asked").write_text("")
                with self.assertRaises(SystemExit):
                    self.quietly(offline.load, folder, "here", "registry.example:5000")
                self.assertEqual(self.asked(), [])

    def test_the_registry_has_to_answer_with_one_digest(self):
        folder, _ = self.packed()
        os.environ["DIGESTS"] = "0"
        with self.assertRaisesRegex(SystemExit, "didn't give one digest"):
            self.quietly(offline.load, folder, "here", "registry.example:5000")
        os.environ["REFUSES"] = "1"
        with self.assertRaisesRegex(SystemExit, "If it needs a sign-in"):
            self.quietly(offline.load, folder, "here", "registry.example:5000")
        for bad in ("https://registry.example", "-x", "registry.example/../a b"):
            with self.assertRaisesRegex(SystemExit, "without https"):
                self.quietly(offline.load, folder, "here", bad)


if __name__ == "__main__":
    unittest.main()
