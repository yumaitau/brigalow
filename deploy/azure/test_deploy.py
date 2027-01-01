"""Unit tests for pure input-validation and rendering helpers in deploy.py (never contacts Azure)."""
import argparse
import base64
import contextlib
import io
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import tomllib
import types
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import deploy


KNOWN_TO_1_80 = set("""auto_policy backend backend_id bind checks_at_once client_id db_host db_user file id image key_name key_version kind location
    macros mode name org programs project purpose registry_server registry_username resource_group review_policy subnet_id subscription tier url""".split())


class DeployHelpersTest(unittest.TestCase):
    def test_a_job_is_only_finished_when_azure_says_so(self):
        def after(*answers):
            waiting = iter(answers)
            return deploy.job_ending(lambda: next(waiting), pause=0, checks=len(answers))
        said = lambda status: {"properties": {"status": status}}
        # Azure not answering isn't the job failing. It used to be, and the job was then deleted partway through.
        self.assertEqual(after(None, said("Running"), None, said("Succeeded")), "Succeeded")
        self.assertEqual(after(said("Processing"), said("Failed")), "Failed")
        self.assertIsNone(after(None, said("Running"), said("Unknown"), {}, {"properties": None}))
        def stopped():
            raise KeyboardInterrupt
        self.assertIsNone(deploy.job_ending(stopped, pause=0))
        # It has to outlast the time that Azure gives a job.
        limit = int((pathlib.Path(deploy.__file__).parent / "job.bicep").read_text().split("replicaTimeout: ")[1].split()[0])
        self.assertGreater(deploy.JOB_CHECKS * deploy.JOB_PAUSE, limit)

    def run_stage(self, *statuses, stage="migrate", log="", start=True, runs=(None, []), delete=True, state=True, more=(), keep=None, tools=True):
        """A whole stage, with a pretend Azure. Returns what was printed, how it ended and what was asked."""
        asked, waiting, known = [], iter(statuses), iter(runs)
        outputs = {name: {"value": name} for name in ("identityPrincipalId", "setupPrincipalId", "registryServer", "registryName", "vaultName", "workspaceName")} | {"databaseHost": {"value": "first-server.postgres.database.azure.com"}}
        def az(command, **_):
            said = " ".join(command)
            asked.append(said)
            answer, code = {}, 0
            if " group show -n" in said and "deployment" not in said:
                answer = {"location": "australiaeast"}
            elif "deployment group show" in said:
                answer = outputs
            elif "flexible-server show" in said:
                answer, code = {"state": "Ready"}, 1 if "mistyped" in said else 0
            elif "resource show" in said:
                answer = {"keyUriWithVersion": "https://vault.example/keys/a/1"}
            elif "/start?" in said:
                answer, code = {"name": "db-migrate-abc123"}, 0 if start else 1
            elif "/executions?" in said:
                found = next(known)
                answer, code = {"value": [{"properties": {"status": status}} for status in found or []]}, 0 if found is not None else 1
            elif "job delete" in said:
                code = 0 if delete else 1
            elif "/executions/" in said:
                status = next(waiting)
                if status is KeyboardInterrupt:
                    raise KeyboardInterrupt
                answer, code = {"properties": {"status": status}}, 0 if status else 1
            elif "workspace show" in said:
                answer = "00000000-0000-0000-0000-000000000000"
            elif "/query" in said:
                answer = {"tables": [{"rows": [[log]]}]}
            elif "acr repository show" in said:
                answer, code = "sha256:0", 0 if tools or "postgres" not in said else 1
            return types.SimpleNamespace(returncode=code, stdout=json.dumps(answer) if "job delete" not in said else "", stderr="no answer")
        with tempfile.TemporaryDirectory() as work, mock.patch.object(deploy.subprocess, "run", az), mock.patch.object(deploy.time, "sleep"), mock.patch.object(deploy.os, "umask"), \
                mock.patch.object(sys, "argv", ["deploy.py", "--subscription", "s", "--group", "g", "--work", work, "--entra", "e", "--stage", stage, *more]), \
                contextlib.redirect_stdout(io.StringIO()) as printed:
            os.chmod(work, 0o700)
            if state:
                (pathlib.Path(work) / "state.json").write_text(json.dumps({name: name for name in ("org", "project", "script_key", "file_key", "vault_label")}))
            try:
                ended = deploy.main()
            except SystemExit as error:
                ended = str(error.code)
            if keep is not None:
                keep.update(json.loads((pathlib.Path(work) / "state.json").read_text()))
        return printed.getvalue(), ended, [i for i, said in enumerate(asked) if "job delete" in said], asked

    def test_a_site_keeps_the_network_it_was_made_with(self):
        choose = lambda internal=False, network=None, made=None: deploy.network_choice(types.SimpleNamespace(internal=internal, network=network), *(made or ([], [])))
        site = lambda internal, range_="10.60.0.0/16": (
            [{"name": "another", "properties": {"vnetConfiguration": {"internal": not internal}}}, {"name": "brigalow-env", "properties": {"vnetConfiguration": {"internal": internal}}}],
            [{"name": "a-hub", "addressSpace": {"addressPrefixes": ["10.99.0.0/16"]}}, {"name": "brigalow-net", "addressSpace": {"addressPrefixes": [range_]}}])
        self.assertEqual(choose(), {"internalOnly": False, "networkRange": "10.60.0.0/16"})
        self.assertEqual(choose(True, "10.61.0.0/16"), {"internalOnly": True, "networkRange": "10.61.0.0/16"})
        # Running it again, years later, by someone who doesn't know what was chosen.
        self.assertEqual(choose(made=site(True, "172.20.0.0/16")), {"internalOnly": True, "networkRange": "172.20.0.0/16"})
        for wrong in ({"internal": True, "made": site(False)}, {"network": "10.61.0.0/16", "made": site(False)}, {"network": "8.8.0.0/16"}, {"network": "10.0.0.0/8"}, {"network": "10.60.1.0/16"}, {"network": "x"}):
            with self.assertRaises(SystemExit, msg=str(wrong)):
                choose(**wrong)

    def test_it_waits_for_the_new_version_and_says_if_it_never_starts(self):
        source = pathlib.Path(deploy.__file__).read_text()
        self.assertLess(source.index("        wait_until_serving()"), source.index('state_file.write_text(json.dumps({**state, "features": features}))'))

    def test_a_restored_database_gets_new_passwords_and_is_remembered(self):
        printed, ended, removed, asked = self.run_stage("Succeeded", "Succeeded", stage="use-restored", runs=(None, None), more=("--server", "restored"), keep=(kept := {}))
        self.assertIsNone(ended, printed)
        self.assertEqual(kept["database_server"], "restored")
        order = [next(i for i, said in enumerate(asked) if wanted in said) for wanted in ("flexibleServers/restored", "-n brigalow-db-owner-password", "create -g g -n db-runtime", "create -g g -n db-migrate")]
        self.assertEqual(order, sorted(order))
        self.assertIn("run the app stage", printed)
        # The one that's in use can be named again, to finish a move that stopped, and it's not remembered if it's the first.
        first = "first-server"
        printed, ended, _, _ = self.run_stage("Succeeded", "Succeeded", stage="use-restored", runs=(None, None), more=("--server", first), keep=(kept := {}))
        self.assertIsNone(ended, printed)
        self.assertNotIn("database_server", kept)
        # A name that isn't there changes nothing.
        _, ended, _, asked = self.run_stage(stage="use-restored", more=("--server", "mistyped"))
        self.assertIn("no database server called mistyped", ended)
        self.assertFalse([said for said in asked if " show " not in said])

    def test_the_database_tools_are_one_exact_image(self):
        # AT-DEP-01.
        # A job with the owner's password never runs whatever a name happens to lead to.
        _, ended, _, asked = self.run_stage("Succeeded", "Succeeded", stage="use-restored", runs=(None, None), more=("--server", "restored"))
        self.assertIsNone(ended)
        self.assertRegex(deploy.POSTGRES, r"^sha256:[0-9a-f]{64}$")
        source = pathlib.Path(deploy.__file__).read_text()
        self.assertNotIn('"/postgres:', source)
        guide = (pathlib.Path(deploy.__file__).parents[2] / "docs/guides/azure-setup.md").read_text()
        self.assertIn("docker.io/library/postgres@" + deploy.POSTGRES, guide)
        # Without it, nothing is changed, and it says how to fetch it.
        for stage, more in (("use-restored", ("--server", "restored")), ("check-restore", ("--server", "restored")), ("passwords", ()), ("database", ("--organisation", "Example"))):
            _, ended, _, asked = self.run_stage(stage=stage, more=more, tools=False)
            self.assertIn("az acr import", str(ended), stage)
            self.assertIn(deploy.POSTGRES, ended)
            self.assertFalse([said for said in asked if " show " not in said and " list " not in said], stage)

    def test_a_lost_private_folder_stops_it_before_anything_changes(self):
        for stage in ("app", "database", "migrate"):
            _, ended, _, asked = self.run_stage(stage=stage, state=False)
            self.assertIn("state.json is missing", ended)
            self.assertFalse([said for said in asked if " show " not in said], stage)

        # Starting again would make a second, empty organisation beside the real one.
        _, ended, _, asked = self.run_stage(stage="prepare", state=False)
        self.assertIn("already has signing keys", ended)
        self.assertFalse([said for said in asked if " show " not in said])

    def test_a_new_subscription_can_run_the_sandbox(self):
        asked = self.run_stage(stage="azure", state=False)[3]
        first = next(i for i, said in enumerate(asked) if "deployment group create" in said)
        self.assertTrue(any("provider register -n Microsoft.ContainerInstance --wait" in said for said in asked[:first]))

    def test_a_job_is_removed_once_it_has_finished_and_never_before(self):
        printed, ended, removed, asked = self.run_stage("Running", None, "Succeeded")
        self.assertEqual((ended, len(removed)), (None, 1))
        self.assertGreater(removed[0], max(i for i, said in enumerate(asked) if "/executions/" in said))
        # A failure says why, and only after the job, which can read passwords, has gone.
        printed, ended, removed, asked = self.run_stage("Running", "Failed", log="Update 31 didn't finish (code 42501).")
        self.assertIn("Update 31 didn't finish (code 42501).", ended)
        self.assertEqual(len(removed), 1)
        self.assertLess(removed[0], next(i for i, said in enumerate(asked) if "/query" in said))
        # Whoever stops waiting doesn't cut the update off, and is told how to tidy up.
        printed, ended, removed, asked = self.run_stage("Running", KeyboardInterrupt)
        self.assertEqual(removed, [])
        self.assertIn("az containerapp job delete -g g -n db-migrate --yes", ended)
        # One that never started isn't left behind. One that may have started is, whatever happened to Azure's reply.
        self.assertEqual(len(self.run_stage(start=False, runs=(None, []))[2]), 1)
        self.assertEqual(len(self.run_stage(start=False, runs=(None, ["Failed"]))[2]), 1)
        for known in (["Running"], None):
            printed, ended, removed, asked = self.run_stage(start=False, runs=(None, known))
            self.assertEqual(removed, [])
            self.assertIn("job execution list", ended)
        # Running it again never replaces one that's still at work.
        printed, ended, removed, asked = self.run_stage(runs=(["Succeeded", "Running"],))
        self.assertEqual(removed, [])
        self.assertIn("nothing was started", ended)
        self.assertFalse(any("job.bicep" in said or "/start?" in said for said in asked))
        # One that can't be removed is never kept quiet.
        printed, ended, removed, asked = self.run_stage("Succeeded", delete=False)
        self.assertIsNone(ended)
        self.assertIn("Couldn't remove db-migrate", printed)

    def test_what_the_password_job_wrote_is_never_shown(self):
        printed, ended, removed, asked = self.run_stage("Failed", stage="passwords", log="PASSWORD 'secret-value'")
        self.assertIn("db-runtime: Failed", ended)
        self.assertNotIn("secret-value", printed + ended)
        self.assertFalse(any("/query" in said for said in asked))
        # Every other job's words are.
        self.assertIn("It said:", self.run_stage("Failed", log="Can't reach the database.")[1])

    def test_a_failed_job_can_say_why(self):
        rows = [["Can\u2019t reach the database."], [""], [None], ["\x1b[2Jmore\n"]]
        self.assertEqual(deploy.job_lines({"tables": [{"rows": rows}]}), ["Can\u2019t reach the database.", "[2Jmore"])
        for nothing in (None, {}, {"tables": []}, {"tables": [{"rows": []}]}):
            self.assertEqual(deploy.job_lines(nothing), [])
        self.assertIn('startswith "db-migrate-abc123"', deploy.job_query("db-migrate-abc123"))
        with self.assertRaises(AssertionError):
            deploy.job_query('x" | union *')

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

    def test_only_a_site_that_chose_the_session_rules_gets_them(self):
        # Versions before 1.109 don't start with these, and going back to one uses the same settings.
        self.assertEqual((deploy.session_rules({}), deploy.sign_out({}, "https://login.test")), ("", {}))
        rules = tomllib.loads(deploy.session_rules({"lock_after": 15}))
        self.assertEqual(rules, {"session": {"lock_after_minutes": 15}, "client_address": {"header": "x-forwarded-for", "proxies": 1}})
        self.assertEqual(deploy.sign_out({"lock_after": 15}, "https://login.test"), {"logout_url": "https://login.test/oauth2/v2.0/logout"})

    def test_revocation_lists_are_web_addresses(self):
        self.assertEqual(deploy.revocation_rule([]), "")
        lists = ["http://pki.example/ca.crl", "https://pki.example/root.crl"]
        both = tomllib.loads(deploy.session_rules({}) + deploy.revocation_rule(lists))
        self.assertEqual(both["revocation"], {"lists": lists})
        for bad in ("ldap:///CN=CA", "pki.example/ca.crl", "/run/ca.crl", "http://a:b@pki.example/ca.crl", ""):
            with self.assertRaises(SystemExit):
                deploy.revocation_rule([bad])
        with self.assertRaises(SystemExit):
            deploy.revocation_rule(lists[:1] * 9)

    def test_the_second_person_is_off_until_somebody_chooses_it(self):
        self.assertEqual((deploy.choose_second_person({"org": "o"}, None), deploy.second_person_rule({})), ({"org": "o"}, ""))
        on = deploy.choose_second_person({"org": "o"}, "on")
        self.assertEqual(deploy.choose_second_person(on, None), on)
        both = tomllib.loads(deploy.session_rules({"lock_after": 15}) + deploy.second_person_rule(on))
        self.assertEqual((both["changes"], both["session"]), ({"second_person": True}, {"lock_after_minutes": 15}))
        self.assertEqual(deploy.choose_second_person(on, "off"), {"org": "o"})

    def test_nothing_is_marked_until_somebody_chooses_a_marking(self):
        self.assertEqual((deploy.choose_marking({"org": "o"}, None), deploy.marking_rule({})), ({"org": "o"}, ""))
        on = deploy.choose_marking({"org": "o"}, "official-sensitive")
        self.assertEqual(deploy.choose_marking(on, None), on)
        self.assertEqual(tomllib.loads(deploy.second_person_rule({"second_person": True}) + deploy.marking_rule(on))["information"], {"marking": "official-sensitive"})
        self.assertEqual(deploy.choose_marking(on, "off"), {"org": "o"})

    def test_the_session_rules_can_be_turned_off_again(self):
        self.assertEqual(deploy.choose_lock({"org": "o"}, None), {"org": "o"})
        on = deploy.choose_lock({"org": "o"}, deploy.lock_after("15"))
        self.assertEqual((on, deploy.choose_lock(on, None)), ({"org": "o", "lock_after": 15}, on))
        self.assertEqual(deploy.session_rules(deploy.choose_lock(on, deploy.lock_after("off"))), "")
        for wrong in ("0", "61", "-5", "never", ""):
            with self.assertRaises(argparse.ArgumentTypeError):
                deploy.lock_after(wrong)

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

    def test_a_group_that_was_never_made_stops_it(self):
        ids = {name: f"0000000{i}-0000-4000-8000-000000000000" for i, name in enumerate(("client_id", "admins", "custodians", "submitters", "approvers"))}
        good = deploy.sign_in_settings(json.dumps({**ids, "cli_scope": "cli", "admins": ids["admins"] + "\n"}))
        self.assertEqual(good, {**ids, "cli_scope": "cli"})
        # An empty file, a name in place of an ID, a missing one, and one group for two roles, which would lose a role.
        for wrong, said in (({"admins": ""}, "admins"), ({"approvers": "brigalow-approvers"}, "approvers"), ({"client_id": None}, "client_id"), ({"approvers": ids["submitters"]}, "a group of its own")):
            with self.assertRaises(SystemExit) as stopped:
                deploy.sign_in_settings(json.dumps({**ids, **wrong}))
            self.assertIn("Nothing was changed", str(stopped.exception))
            self.assertIn(said, str(stopped.exception))

    def test_a_slip_in_a_network_range_stops_it(self):
        good = ["203.0.113.10/32", "203.0.113.0/24", "198.51.100.7"]
        self.assertEqual(deploy.networks_allowed(good), good)
        for wrong, said in (("203.0.113.10/2", "1,073,741,824 addresses. For the 256 around it, write 203.0.113.0/24. For one"), ("203.0.113.10/24", "203.0.113.0/24"), ("203.0.113.300/32", "isn't a network range"), ("office", "isn't a network range")):
            with self.assertRaises(SystemExit) as stopped:
                deploy.networks_allowed([wrong])
            self.assertIn(said, str(stopped.exception))

    def test_an_organisations_name_can_be_corrected(self):
        printed, ended, removed, asked = self.run_stage("Succeeded", stage="rename", more=("--organisation", "Example Department"))
        self.assertIsNone(ended, printed)
        self.assertTrue(any("create -g g -n db-rename" in said for said in asked))

    def test_an_earlier_version_can_start_with_these_settings(self):
        chosen = lambda **more: types.SimpleNamespace(checks_at_once=3, gb_a_day=None, **more)
        self.assertEqual(deploy.limits(chosen()), "checks_at_once = 3")
        some = chosen()
        some.gb_a_day = 20
        self.assertEqual(tomllib.loads(deploy.limits(some)), {"checks_at_once": 3, "gb_a_day": 20})
        # What every installation gets. Version 1.80 knows all of these, and it refuses to start with one it doesn't.
        source = pathlib.Path(deploy.__file__).read_text()
        always = source[source.index('config = f"""mode = "production"'):source.index('without_review = {q(state["without_review"])}')]
        names = set(re.findall(r'(?m)^(?:config = f""")?([a-z_]+) = ', always))
        self.assertEqual(names - KNOWN_TO_1_80, set(), "an older server won't start with this, so write it only when it's chosen")

    def test_a_move_to_a_restored_copy_works_with_an_earlier_version(self):
        with tempfile.TemporaryDirectory() as folder:
            tool = pathlib.Path(folder) / "brigalow-admin"
            for knows, expected in (("migrate|database-moved", ["migrate", "database-moved --help", "database-moved --org 7"]), ("migrate", ["migrate", "database-moved --help"])):
                log = pathlib.Path(folder) / "log"
                log.write_text("")
                tool.write_text(f'#!/bin/sh\necho "$*" >> "{log}"\ncase "$1" in {knows}) exit 0;; *) exit 2;; esac\n')
                tool.chmod(0o755)
                done = subprocess.run(["sh", "-ec", deploy.MOVED], env={"PATH": f"{folder}:/usr/bin:/bin", "ORG": "7"}, capture_output=True, text=True)
                self.assertEqual((done.returncode, log.read_text().splitlines()), (0, expected))
                self.assertEqual("cannot mark" in done.stdout, knows == "migrate")
            # An update that fails still stops it.
            tool.write_text("#!/bin/sh\nexit 1\n")
            self.assertEqual(subprocess.run(["sh", "-ec", deploy.MOVED], env={"PATH": f"{folder}:/usr/bin:/bin", "ORG": "7"}).returncode, 1)

    def test_every_option_that_turns_something_on_is_remembered(self):
        source = pathlib.Path(deploy.__file__).read_text()
        for name in deploy.FEATURES:
            self.assertIn(f'"--{name}"' if name != "support" else '"--support-"', source, name)


if __name__ == "__main__":
    unittest.main()
