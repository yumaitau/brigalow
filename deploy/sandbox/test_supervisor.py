#!/usr/bin/env python3
"""Unit tests for deploy/sandbox/supervisor.py (no container or ClamAV needed)."""
import base64
import hashlib
import importlib.util
import pathlib
import tempfile
import unittest
from unittest import mock

SUPERVISOR_PATH = pathlib.Path(__file__).with_name("supervisor.py")
SPEC = importlib.util.spec_from_file_location("supervisor", SUPERVISOR_PATH)
supervisor = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(supervisor)


class SupervisorTests(unittest.TestCase):
    def test_events_parses_execve_execveat_network_and_file_ops(self):
        trace_lines = "\n".join([
            '100 execve("/usr/bin/setpriv", ["setpriv", "pwsh"], 0x0) = 0',
            '100 execve("/usr/bin/pwsh", ["pwsh", "-File", "/work/sample.ps1"], 0x0) = 0',
            '101 execve("/bin/sh", ["sh", "-c", "echo [pwn] && id"], 0x0) = 0',
            '102 execveat(3, "/tmp/payload", ["/tmp/payload", "--quiet"], 0x0, 0) = 0',
            # strace shortens a long argument, and can fail to read any of them.
            '103 execve("/bin/sh", ["sh", "-c", "' + "a" * 50 + '"..., "x"], 0x0) = 0',
            '104 execve(0x7ffd, [0x1], 0x0) = 0',
            '102 connect(4, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("1.1.1.1")}, 16) = 0',
            '102 connect(5, {sa_family=AF_INET6, sin6_port=htons(443), inet_pton(AF_INET6, "2001:db8::1", &sin6_addr)}, 28) = -1 ENOENT',
            '102 sendto(6, "hi", 2, 0, {sa_family=AF_INET, sin_port=htons(8443), sin_addr=inet_addr("198.51.100.7")}, 16) = 2',
            '102 openat(AT_FDCWD, "/tmp/abcdef12.xyz.ps1", O_WRONLY|O_CREAT) = 3',
            '102 openat(AT_FDCWD, "/tmp/dropped.txt", O_WRONLY|O_CREAT|O_TRUNC) = 4',
            '102 openat2(AT_FDCWD, "/tmp/dropped2.txt", {flags=O_WRONLY|O_CREAT, mode=0644}, 24) = 5',
            '102 unlinkat(AT_FDCWD, "/tmp/victim.txt", 0) = 0',
            '102 renameat2(AT_FDCWD, "/tmp/a", AT_FDCWD, "/tmp/b", 0) = 0',
            '102 openat(AT_FDCWD, "/tmp/missing", O_WRONLY) = -1 ENOENT',
        ])
        with tempfile.NamedTemporaryFile("w", delete=False) as tf:
            tf.write(trace_lines)
            trace_path = tf.name
        try:
            found, started = supervisor.events(trace_path)
        finally:
            pathlib.Path(trace_path).unlink(missing_ok=True)
        self.assertTrue(started)
        self.assertEqual(
            found,
            [
                {"kind": "process", "detail": "sh -c echo [pwn] && id"},
                {"kind": "process", "detail": "/tmp/payload --quiet"},
                {"kind": "process", "detail": "sh -c " + "a" * 50 + " x"},
                {"kind": "process", "detail": "104 execve(0x7ffd, [0x1], 0x0) = 0"},
                {"kind": "network", "detail": "DNS lookup"},
                {"kind": "network", "detail": "2001:db8::1 port 443"},
                {"kind": "network", "detail": "198.51.100.7 port 8443"},
                {"kind": "file_write", "detail": "/tmp/dropped.txt"},
                {"kind": "file_write", "detail": "/tmp/dropped2.txt"},
                {"kind": "file_delete", "detail": "/tmp/victim.txt"},
                {"kind": "file_write", "detail": "/tmp/b"},
            ],
        )

    def test_events_caps_at_500_unique_items(self):
        lines = ['100 execve("/usr/bin/pwsh", ["pwsh", "-File", "/work/sample.ps1"], 0x0) = 0']
        lines.extend(
            f'101 openat(AT_FDCWD, "/tmp/{i % 6}/f{i}.txt", O_WRONLY|O_CREAT) = 3'
            for i in range(600)
        )
        with tempfile.NamedTemporaryFile("w", delete=False) as tf:
            tf.write("\n".join(lines))
            trace_path = tf.name
        try:
            found, started = supervisor.events(trace_path)
        finally:
            pathlib.Path(trace_path).unlink(missing_ok=True)
        self.assertTrue(started)
        self.assertEqual(len(found), 500)
        self.assertEqual(found[-1], {"kind": "file_write", "detail": "101 more things, which didn't fit in the report"})

    def test_hundreds_of_files_cannot_hide_a_connection_or_a_program(self):
        lines = ['100 execve("/usr/bin/pwsh", ["pwsh", "-File", "/work/sample.ps1"], 0x0) = 0']
        lines.extend(f'101 openat(AT_FDCWD, "/tmp/f{i}.txt", O_WRONLY|O_CREAT) = 3' for i in range(600))
        lines.append('101 openat(AT_FDCWD, "/home/sample/startup.sh", O_WRONLY|O_CREAT) = 3')
        lines.append('101 connect(4, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("203.0.113.9")}, 16) = 0')
        lines.append('102 execve("/bin/sh", ["sh", "-c", "id"], 0x0) = 0')
        with tempfile.NamedTemporaryFile("w", delete=False) as tf:
            tf.write("\n".join(lines))
        try:
            found, _ = supervisor.events(tf.name)
        finally:
            pathlib.Path(tf.name).unlink(missing_ok=True)
        self.assertEqual(found[0], {"kind": "process", "detail": "sh -c id"})
        self.assertEqual(found[1], {"kind": "network", "detail": "203.0.113.9 port 443"})
        # A hundred of them, the one that was somewhere else, and how many more there were.
        self.assertEqual(len(found), 2 + 100 + 1 + 1)
        self.assertIn({"kind": "file_write", "detail": "/home/sample/startup.sh"}, found)
        self.assertEqual(found[-1]["detail"], "500 more things, which didn't fit in the report")

    def test_hundreds_of_programs_cannot_hide_a_connection_either(self):
        lines = ['100 execve("/usr/bin/pwsh", ["pwsh", "-File", "/work/sample.ps1"], 0x0) = 0']
        lines.extend(f'101 execve("/bin/sh", ["sh", "-c", "echo {i}"], 0x0) = 0' for i in range(900))
        lines.extend(f'101 openat(AT_FDCWD, "/tmp/{i % 9}/f{i}.txt", O_WRONLY|O_CREAT) = 3' for i in range(900))
        # The same one again and again is still one thing.
        lines.extend(['101 connect(4, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("203.0.113.9")}, 16) = 0'] * 50)
        with tempfile.NamedTemporaryFile("w", delete=False) as tf:
            tf.write("\n".join(lines))
        try:
            found, _ = supervisor.events(tf.name)
        finally:
            pathlib.Path(tf.name).unlink(missing_ok=True)
        kinds = [f["kind"] for f in found]
        self.assertEqual((len(found), kinds.count("network")), (500, 1))
        self.assertTrue(min(kinds.count("process"), kinds.count("file_write")) >= 166)
        self.assertEqual(found[-1]["detail"], "1302 more things, which didn't fit in the report")

    def test_antivirus_fails_closed_on_unparsed_exit_1_and_limit_exceeded(self):
        fake_ver = mock.Mock(stdout="ClamAV 1.4.0\n", returncode=0)

        # Clean scan (exit 0)
        with mock.patch("subprocess.run", side_effect=[mock.Mock(stdout="/evidence/sample.ps1: OK\n", returncode=0), fake_ver]):
            av = supervisor.antivirus("/evidence/sample.ps1")
        self.assertEqual(av, {"engine": "ClamAV 1.4.0", "completed": True, "infected": None})

        # Malware detected (exit 1 with FOUND)
        with mock.patch("subprocess.run", side_effect=[mock.Mock(stdout="/evidence/sample.ps1: Eicar-Signature FOUND\n", returncode=1), fake_ver]):
            av = supervisor.antivirus("/evidence/sample.ps1")
        self.assertEqual(av, {"engine": "ClamAV 1.4.0", "completed": True, "infected": "Eicar-Signature"})

        # Exit 1 without FOUND line must NOT look clean.
        with mock.patch("subprocess.run", side_effect=[mock.Mock(stdout="unexpected error\n", returncode=1), fake_ver]):
            av = supervisor.antivirus("/evidence/sample.ps1")
        self.assertFalse(av["completed"])
        self.assertIsNone(av["infected"])

        # Limits exceeded must report incomplete and not infected.
        with mock.patch("subprocess.run", side_effect=[mock.Mock(stdout="/evidence/sample.ps1: Heuristics.Limits.Exceeded.MaxFilesize FOUND\n", returncode=1), fake_ver]):
            av = supervisor.antivirus("/evidence/sample.ps1")
        self.assertFalse(av["completed"])
        self.assertIsNone(av["infected"])

    def test_files_that_only_describe_things_are_never_run(self):
        for suffix in (".psd1", ".ps1xml"):
            with mock.patch.object(supervisor.subprocess, "run", side_effect=AssertionError("it was run")):
                self.assertEqual(supervisor.detonate(b"<a/>", suffix), {"completed": True, "timed_out": False, "exit_code": 0, "events": []})

    def test_scan_rejects_bad_types_and_extensions(self):
        for bad in [
            "not-a-dict",
            {"version": 2, "name": "a.ps1", "nonce": "n", "content": "QQ=="},
            {"version": 1, "name": 123, "nonce": "n", "content": "QQ=="},
            {"version": 1, "name": "", "nonce": "n", "content": "QQ=="},
            {"version": 1, "name": "a\x00.ps1", "nonce": "n", "content": "QQ=="},
            {"version": 1, "name": "a.ps1", "nonce": "", "content": "QQ=="},
            {"version": 1, "name": "a.ps1", "nonce": "x" * 257, "content": "QQ=="},
            {"version": 1, "name": "a.ps1", "nonce": None, "content": "QQ=="},
            {"version": 1, "name": "a.txt", "nonce": "n", "content": "QQ=="},
            {"version": 1, "name": "a.ps1", "nonce": "n", "content": ""},
            {"version": 1, "name": "a.ps1", "nonce": "n", "content": "A" * (supervisor.MAX_BYTES * 4 // 3 + 12)},
        ]:
            with self.assertRaises(ValueError):
                supervisor.scan(bad)

    def test_many_files_are_told_apart(self):
        said = supervisor.verdicts("\n".join([
            "/evidence/again/0000.ps1: OK",
            "/evidence/again/0001.ps1: Win.Test.EICAR_HDB-1 FOUND",
            "/evidence/again/0002.msi: Heuristics.Limits.Exceeded.MaxFileSize FOUND",
            "/evidence/again/0003.msi: Heuristics.Limits.Exceeded.MaxFileSize FOUND",
            "/evidence/again/0003.msi: Win.Trojan.Example FOUND",
            "/evidence/again/0004.ps1: Can't open file ERROR",
            "LibClamAV Warning: something else",
        ]))
        # One that wasn't scanned in full isn't clean, and isn't malware. It's just not there.
        self.assertEqual(said, {"0000.ps1": None, "0001.ps1": "Win.Test.EICAR_HDB-1", "0003.msi": "Win.Trojan.Example"})

    def test_looking_again_rejects_bad_requests(self):
        good = {"id": "1", "name": "a.ps1", "content": "QQ=="}
        for bad in [
            "not-a-dict",
            {"version": 2, "nonce": "n", "files": [good]},
            {"version": 1, "nonce": "", "files": [good]},
            {"version": 1, "nonce": "n", "files": []},
            {"version": 1, "nonce": "n", "files": [good] * (supervisor.MOST_FILES + 1)},
            {"version": 1, "nonce": "n", "files": ["a.ps1"]},
            {"version": 1, "nonce": "n", "files": [{**good, "name": "a.txt"}]},
            {"version": 1, "nonce": "n", "files": [{**good, "id": 1}]},
            {"version": 1, "nonce": "n", "files": [{**good, "content": ""}]},
            {"version": 1, "nonce": "n", "files": [{**good, "content": "not base64"}]},
        ]:
            with self.assertRaises((ValueError, KeyError)), mock.patch("os.makedirs"), mock.patch("shutil.rmtree"), mock.patch("builtins.open", mock.mock_open()):
                supervisor.again(bad)

    def test_it_says_which_rules_it_has_only_when_asked(self):
        # A server from before 1.103 refuses an answer with anything it doesn't know.
        rules = mock.patch("builtins.open", mock.mock_open(read_data=b"# rules"))
        content = base64.b64encode(b"MZ").decode()
        ask = {"version": 1, "name": "a.exe", "nonce": "n", "content": content}
        with rules, mock.patch("os.makedirs"), mock.patch("shutil.rmtree"), mock.patch.object(supervisor, "antivirus", return_value={}):
            self.assertNotIn("rules", supervisor.scan(ask))
            said = supervisor.scan({**ask, "rules": True})["rules"]
        self.assertEqual(said, {"id": hashlib.sha256(b"# rules").hexdigest()[:12], "starts": supervisor.STARTS})


if __name__ == "__main__":
    unittest.main()
