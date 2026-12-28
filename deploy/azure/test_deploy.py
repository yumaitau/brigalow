"""Unit tests for pure input-validation and rendering helpers in deploy.py (never contacts Azure)."""
import base64
import pathlib
import subprocess
import sys
import tempfile
import tomllib
import types
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import deploy


class DeployHelpersTest(unittest.TestCase):
    def test_feed_secret_names(self):
        self.assertEqual(deploy.feed_secret("ACSC CTIS Feed"), "threat-feed-acsc-ctis-feed")
        for bad in ("", "!!!", "a" * 116):
            with self.assertRaises(SystemExit):
                deploy.feed_secret(bad)

    def test_parse_policies(self):
        self.assertEqual(deploy.parse_policies("scripts-auto,scripts-review"), ("scripts-auto", "scripts-review"))
        for bad in ("", "only-one", "a,b,c", "a,", ",b"):
            with self.assertRaises(SystemExit):
                deploy.parse_policies(bad)

    def test_validate_server_name(self):
        self.assertEqual(
            deploy.validate_server_name("brigalow-pg-restore-1", "brigalow-pg-live.postgres.database.azure.com"),
            "brigalow-pg-restore-1",
        )
        for bad in (None, "", "brigalow-pg-live", "bad server", "-leading", "trailing-", "a;rm"):
            with self.assertRaises(SystemExit):
                deploy.validate_server_name(bad, "brigalow-pg-live.postgres.database.azure.com")

    def test_validate_work_dir_rejects_open_permissions_and_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ok = root / "ok"
            ok.mkdir(mode=0o700)
            deploy.validate_work_dir(ok)

            open_dir = root / "open"
            open_dir.mkdir(mode=0o755)
            with self.assertRaises(SystemExit):
                deploy.validate_work_dir(open_dir)

            link = root / "link"
            link.symlink_to(ok)
            with self.assertRaises(SystemExit):
                deploy.validate_work_dir(link)

    def test_render_threat_feed_emits_valid_toml_and_blocks_overrides(self):
        rendered = deploy.render_threat_feed(
            "00000000-0000-0000-0000-000000000001",
            {"name": "CTIS", "url": "https://feed.example/taxii2/", "collection": "abc", "optional": None},
            "https://vault.example/secrets/threat-feed-ctis",
            "00000000-0000-0000-0000-000000000002",
        )
        parsed = tomllib.loads(rendered)
        self.assertEqual(len(parsed["threat_feeds"]), 1)
        self.assertEqual(parsed["threat_feeds"][0]["name"], "CTIS")
        self.assertNotIn("optional", parsed["threat_feeds"][0])
        self.assertEqual(parsed["threat_feeds"][0]["secret_url"], "https://vault.example/secrets/threat-feed-ctis")

        for bad in (
            {"org": "override", "name": "X"},
            {"secret_url": "https://evil.example", "name": "X"},
            {"client_id": "1", "name": "X"},
            {"bad key\n[extra]": "v"},
        ):
            with self.assertRaises(SystemExit):
                deploy.render_threat_feed("00000000-0000-0000-0000-000000000001", bad)

    def test_a_webhook_is_checked_before_anything_changes(self):
        args = ("https://kv.vault.azure.net/secrets/webhook-key", "00000000-0000-0000-0000-000000000002")
        org = "00000000-0000-0000-0000-000000000001"
        made = tomllib.loads(deploy.render_webhook(org, "https://hooks.example/brigalow", "request.signed, request.rejected", *args))["notifications"]
        self.assertEqual(made, [{"org": org, "url": "https://hooks.example/brigalow", "secret_url": args[0], "client_id": args[1], "events": ["request.signed", "request.rejected"]}])
        for bad in ("http://hooks.example/", "https:///x", "https://a:b@hooks.example/", "https://hooks.example/?key=1", "https://hooks.example/#a", "hooks.example"):
            with self.assertRaises(SystemExit):
                deploy.render_webhook(org, bad, "all", *args)
        for bad in ("", " , ", "everything", "request.signed,nope"):
            with self.assertRaises(SystemExit):
                deploy.render_webhook(org, "https://hooks.example/", bad, *args)
        self.assertEqual(deploy.webhook_key("a" * 32), "a" * 32)
        for bad in ("", "a" * 31, "a" * 31 + "\n", "\u00e9" * 32):
            with self.assertRaises(SystemExit):
                deploy.webhook_key(bad)
        # The same names as crates/brigalow-server/src/notifications.rs.
        rust = (pathlib.Path(deploy.__file__).parents[2] / "crates/brigalow-server/src/notifications.rs").read_text()
        for event in deploy.EVENTS:
            self.assertIn(f'=> "{event}"', rust)
        self.assertEqual(rust.count('=> "approval.') + rust.count('=> "request.'), len(deploy.EVENTS))

    def test_a_logo_travels_as_text(self):
        with tempfile.TemporaryDirectory() as tmp:
            file = pathlib.Path(tmp) / "logo"
            for picture in (b"\x89PNG\r\n\x1a\n" + bytes(range(256)), b'<?xml version="1.0"?>\n<SVG/>'):
                file.write_bytes(picture)
                self.assertEqual(base64.b64decode(deploy.logo_text(file)), picture)
            for bad in (b"", b"GIF89a", b"\x89PNG\r\n\x1a\n" + bytes(256 * 1024)):
                file.write_bytes(bad)
                with self.assertRaises(SystemExit):
                    deploy.logo_text(file)

    def test_the_root_certificate_names_itself(self):
        with tempfile.TemporaryDirectory() as tmp:
            pem = pathlib.Path(tmp) / "root.pem"
            for subject, name in (("/O=Example Department/CN=Example = Root", "Example = Root"), ("/O=Example Department", "Example Department")):
                subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "/dev/null", "-out", str(pem), "-days", "1", "-subj", subject], check=True, capture_output=True)
                self.assertEqual(deploy.certificate_name(pem), name)

    def test_a_new_key_works_next_to_the_old_one_until_it_takes_over(self):
        first = {"org": "o", "project": "p", "script_key": "id-1", "file_key": "id-f"}
        self.assertEqual(deploy.key_bindings(first), [("id-1", "intake", "script-signing"), ("id-f", "test", "file-signing")])
        for bad in (None, "", "has spaces", "a/b", "script-signing", "file-signing"):
            with self.assertRaises(SystemExit):
                deploy.start_new_key(first, bad)
        with self.assertRaises(SystemExit):
            deploy.finish_new_key(first)

        both = deploy.start_new_key(first, "script-signing-2027-02")
        self.assertNotIn("next_script_key", first)
        new = both["next_script_key"]["id"]
        self.assertEqual([k[0] for k in deploy.key_bindings(both)], ["id-1", new, "id-f"])
        # Running it again carries on with the same key. Another name would leave one half made.
        self.assertEqual(deploy.start_new_key(both, "script-signing-2027-02"), both)
        with self.assertRaises(SystemExit):
            deploy.start_new_key(both, "another")

        after = deploy.finish_new_key(both)
        self.assertEqual(deploy.key_bindings(after), [(new, "intake", "script-signing-2027-02"), ("id-f", "test", "file-signing")])
        self.assertNotIn("next_script_key", after)
        for used in ("script-signing", "script-signing-2027-02"):
            with self.assertRaises(SystemExit):
                deploy.start_new_key(after, used)
        # The year after that.
        again = deploy.finish_new_key(deploy.start_new_key(after, "script-signing-2028-02"))
        self.assertEqual(again["old_script_key_names"], ["script-signing", "script-signing-2027-02"])

    def test_leaving_the_option_out_never_signs_more_without_review(self):
        self.assertEqual(deploy.choose_without_review({"org": "o"}, None), {"org": "o", "without_review": "plain"})
        for choice in deploy.WITHOUT_REVIEW:
            state = deploy.choose_without_review({"org": "o"}, choice)
            self.assertEqual(deploy.choose_without_review(state, None), state)
        self.assertEqual(deploy.choose_without_review({"without_review": "nothing"}, "plain")["without_review"], "plain")


    def test_a_forgotten_option_never_turns_something_off(self):
        nothing = {name.replace("-", "_"): None for name in deploy.FEATURES if name != "support"} | {"turn_off": None}
        def run(state, **options):
            return deploy.check_nothing_is_lost(state, types.SimpleNamespace(**{**nothing, **options}))
        on = run({}, tsa="tsa", sentinel=True, macros=True, allow=["203.0.113.0/28"], support_phone="02 5550 1234")
        self.assertEqual(on, ["allow", "macros", "sentinel", "support", "tsa"])
        state = {"features": on}
        same = {"tsa": "other", "sentinel": True, "allow": ["198.51.100.0/24"], "support_name": "Service Desk"}
        # Adding something, or changing how it's set, is fine. An older private folder has nothing to compare with.
        self.assertIn("programs", run(state, macros=True, programs=True, **same))
        self.assertEqual(run({"org": "o"}), [])
        with self.assertRaises(SystemExit) as stopped:
            run(state, allow=["203.0.113.0/28"], macros=True)
        said = str(stopped.exception)
        for text in ("Nothing has changed", "--sentinel: ", "--support-name and the others: ", "--tsa: timestamps", "--turn-off sentinel,support,tsa "):
            self.assertIn(text, said)
        self.assertNotIn("--macros", said)
        # Someone can mean it, but only by naming each one.
        self.assertNotIn("macros", run(state, turn_off="macros", **same))
        for wrong in ({"turn_off": "macro", **same}, {"turn_off": "macros", "macros": True, **same}, {"turn_off": "sentinel", **same}):
            with self.assertRaises(SystemExit):
                run(state, **wrong)

    def test_every_option_that_turns_something_on_is_remembered(self):
        source = pathlib.Path(deploy.__file__).read_text()
        for name in deploy.FEATURES:
            self.assertIn(f'"--{name}"' if name != "support" else '"--support-"', source, name)


if __name__ == "__main__":
    unittest.main()
