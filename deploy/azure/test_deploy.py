"""Unit tests for pure input-validation and rendering helpers in deploy.py (never contacts Azure)."""
import pathlib
import sys
import tempfile
import tomllib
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


if __name__ == "__main__":
    unittest.main()
