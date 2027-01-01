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

    def run_stage(self, *statuses, stage="migrate", log="", start=True, runs=(None, []), delete=True, state=True, more=(), keep=None, tools=True, azure=None, sent=None, extra=None):
        """A whole stage, with a pretend Azure. Returns what was printed, how it ended and what was asked. `azure` has answers to
        use first, by part of the question. `sent` collects what each template was given, and `extra` adds to what main.bicep made."""
        asked, waiting, known = [], iter(statuses), iter(runs)
        outputs = {name: {"value": name} for name in ("identityPrincipalId", "setupPrincipalId", "registryServer", "registryName", "vaultName", "workspaceName")} | {"databaseHost": {"value": "first-server.postgres.database.azure.com"}} | {name: {"value": value} for name, value in (extra or {}).items()}
        def az(command, **how):
            said = " ".join(command)
            if command[0] != "az":
                return real(command, **how)
            asked.append(said)
            answer, code = {}, 0
            if sent is not None and "deployment group create" in said:
                sent[command[command.index("-n") + 1]] = {name: value["value"] for name, value in json.loads(how["input"])["parameters"].items()}
            if mine := next((part for part in azure or {} if part in said), None):
                answer = azure[mine](said, how) if callable(azure[mine]) else azure[mine]
                code = 1 if answer is None else 0
            elif " group show -n" in said and "deployment" not in said:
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
        real = subprocess.run
        with tempfile.TemporaryDirectory() as work, mock.patch.object(deploy.subprocess, "run", az), mock.patch.object(deploy.time, "sleep"), mock.patch.object(deploy.os, "umask"), \
                mock.patch.object(sys, "argv", ["deploy.py", "--subscription", "s", "--group", "g", "--work", work, "--entra", "e", "--stage", stage, *more]), \
                contextlib.redirect_stdout(io.StringIO()) as printed:
            os.chmod(work, 0o700)
            if state:
                (pathlib.Path(work) / "state.json").write_text(json.dumps({name: name for name in ("org", "project", "script_key", "file_key", "vault_label")} | (state if isinstance(state, dict) else {})))
            try:
                ended = deploy.main()
            except SystemExit as error:
                ended = str(error.code)
            if keep is not None and (pathlib.Path(work) / "state.json").exists():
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
        self.assertLess(source.index("        wait_until_serving()"), source.index('state_file.write_text(json.dumps({**state, **on, "features": features,'))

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
        self.assertEqual(deploy.key_bindings(first), [("id-1", "intake", "script-signing", "p"), ("id-f", "test", "file-signing", "p")])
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
        self.assertEqual(deploy.key_bindings(after), [(new, "intake", "script-signing-2027-02", "p"), ("id-f", "test", "file-signing", "p")])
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

    def test_programs_and_macros_can_have_a_policy_of_their_own(self):
        chosen = lambda **more: types.SimpleNamespace(**{"macros": True, "programs": True, **more})
        self.assertEqual(deploy.own_policies(chosen(), "scripts-auto"), "", "an earlier version won't start with this, so it's only there when it's chosen")
        one = chosen(program_policy="programs-review")
        self.assertEqual(tomllib.loads(deploy.own_policies(one, "scripts-auto")), {"program_policy": "programs-review"})
        both = chosen(macro_policy="strict", program_policy="strict")
        self.assertEqual(tomllib.loads(deploy.own_policies(both, "scripts-auto")), {"macro_policy": "strict", "program_policy": "strict"})
        for wrong, said in (({"program_policy": "scripts-auto"}, "can't be scripts-auto"), ({"macro_policy": ""}, "name of one policy"), ({"macro_policy": "a,b"}, "name of one policy"),
                            ({"program_policy": "strict", "programs": False}, "needs --programs"), ({"macro_policy": "strict", "macros": False}, "needs --macros")):
            with self.assertRaises(SystemExit) as stopped:
                deploy.own_policies(chosen(**wrong), "scripts-auto")
            self.assertIn(said, str(stopped.exception))
        # It belongs to the project's settings, so it has to come before any other part of the file.
        source = pathlib.Path(deploy.__file__).read_text()
        self.assertIn('without_review = {q(without_review)}\n{own}"""', source)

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
        on = run({}, tsa=["tsa"], sentinel=True, macros=True, allow=["203.0.113.0/28"], support_phone="02 5550 1234")
        self.assertEqual(on, ["allow", "macros", "sentinel", "support", "tsa"])
        state = {"features": on}
        same = {"tsa": ["other"], "sentinel": True, "allow": ["198.51.100.0/24"], "support_name": "Service Desk"}
        # Adding something, or changing how it's set, is fine. An older private folder has nothing to compare with.
        self.assertIn("programs", run(state, macros=True, programs=True, **same))
        self.assertEqual(run({"org": "o"}), [])
        with self.assertRaises(SystemExit) as stopped:
            run(state, allow=["203.0.113.0/28"], macros=True)
        said = str(stopped.exception)
        for text in ("Nothing has changed", "--sentinel: ", "--support-name and the others: ", "--tsa: timestamps", "--turn-off sentinel,support,tsa "):
            self.assertIn(text, said)
        self.assertNotIn("--macros", said)
        # Without this, one person could approve a program that needed two.
        strict = {"features": run({}, programs=True, program_policy="strict")}
        self.assertEqual(strict["features"], ["program-policy", "programs"])
        with self.assertRaises(SystemExit) as stopped:
            run(strict, programs=True)
        self.assertIn("--program-policy: the policy that only programs", str(stopped.exception))
        self.assertEqual(run(strict, programs=True, turn_off="program-policy"), ["programs"])
        # A second timestamp service can be forgotten as well. The option is there, only once instead of twice.
        two = {"features": run({}, tsa=["a", "b"])}
        self.assertEqual(two["features"], ["second-tsa", "tsa"])
        with self.assertRaises(SystemExit) as stopped:
            run(two, tsa=["a"])
        self.assertIn("--tsa a second time: your other timestamp services", str(stopped.exception))
        self.assertEqual(run(two, tsa=["a"], turn_off="second-tsa"), ["tsa"])
        self.assertEqual(run({"features": ["tsa"]}, tsa=["a", "b"]), ["second-tsa", "tsa"])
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

    def test_a_group_for_one_project_is_kept_apart_from_the_others(self):
        ids = {name: f"0000000{i}-0000-4000-8000-000000000000" for i, name in enumerate(("client_id", "admins", "custodians", "submitters", "approvers"))}
        one = {"group": "0000000a-0000-4000-8000-000000000000", "role": "approver", "project": "000000aa-0000-4000-8000-000000000000"}
        other = {**one, "role": "submitter"}
        with tempfile.TemporaryDirectory() as folder:
            file = pathlib.Path(folder) / "teams.json"
            def human(entries, *more):
                file.write_text(entries if isinstance(entries, str) else json.dumps(entries))
                printed, ended, sent, asked = self.app_stage("--teams", str(file), *more)
                return ended, sent and json.loads(sent["brigalow-app"]["identityConfig"])["authorities"][0]["human"], asked
            # Without it, nothing is written that an earlier version wouldn't know.
            _, ended, sent, _ = self.app_stage()
            self.assertIsNone(ended)
            self.assertNotIn("group_projects", sent["brigalow-app"]["identityConfig"])
            ended, settings, _ = human([{**one, "group": one["group"].upper()}, other])
            self.assertIsNone(ended)
            self.assertEqual(settings["group_projects"], [one, other])
            # Never among the ones for the whole organisation, where an earlier version would take it to be one.
            self.assertEqual(set(settings["group_roles"]), {ids[name] for name in ("admins", "custodians", "submitters", "approvers")})
            for wrong, said in (("{", "isn't JSON"), ([], "a list"), ({"a": 1}, "a list"), ([{"group": one["group"]}], "needs a group, a role and a project"), ([{**one, "extra": 1}], "nothing else"),
                                ([{**one, "group": "payroll"}], "needs the group's ID"), ([one, {**other, "project": ""}], "entry 2 needs the project's ID"),
                                ([{**one, "role": "org_admin"}], "'org_admin'"), ([{**one, "role": "key_custodian"}], "it can be submitter"),
                                ([{**one, "group": ids["approvers"]}], "the same group as approvers"), ([one, other, one], "entry 3 is there twice")):
                ended, settings, asked = human(wrong)
                self.assertIn("Nothing was changed", str(ended))
                self.assertIn(said, str(ended))
                self.assertFalse(settings)
                self.assertFalse([call for call in asked if " create " in call or " update " in call], asked)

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
        uploads = source[source.index("def takes_uploads("):source.index("# The server connects to 100 keys")]
        always = source[source.index('config = f"""mode = "production"'):source.index('""" + takes_uploads(')] + uploads[:uploads.index("without_review = {q(")]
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

    # A site that's been there a while, as the azure stage finds it.
    def site(self, *there, storage=32, mode="Disabled", size=("Standard_B1ms", "Burstable"), route=None, peerings=()):
        kinds = {"brigalow-kv-abc234": "Microsoft.KeyVault/vaults", "brigalow-pg-abc234": "Microsoft.DBforPostgreSQL/flexibleServers", "brigalow-pg-backup": "Microsoft.DBforPostgreSQL/flexibleServers",
                 "brigalowabc234private": "Microsoft.ContainerRegistry/registries", "brigalow-monitor": "microsoft.insights/privateLinkScopes"}
        return {"resource list": [{"type": kinds[name], "name": name} for name in ("brigalow-kv-abc234", "brigalow-pg-abc234", "brigalow-pg-backup", *there)],
                "network vnet list": [{"name": "brigalow-net", "addressSpace": {"addressPrefixes": ["10.60.0.0/16"]}, "virtualNetworkPeerings": list(peerings),
                                       "subnets": [{"name": "app", "routeTable": route}, {"name": "sandbox"}]}],
                "flexibleServers/brigalow-pg-abc234?": {"name": "brigalow-pg-abc234", "sku": {"name": size[0], "tier": size[1]}, "properties": {"storage": {"storageSizeGB": storage}, "highAvailability": {"mode": mode}}}}

    OURS = {"id": "/subscriptions/s/resourceGroups/G/providers/Microsoft.Network/routeTables/brigalow-routes"}
    THEIRS = {"id": "/subscriptions/s/resourceGroups/rg-hub/providers/Microsoft.Network/routeTables/spokes"}
    HUB = {"name": "to-hub", "peeringState": "Connected", "remoteAddressSpace": {"addressPrefixes": ["fd00::/64", "10.0.0.0/16"]}}
    BIG = ("Standard_D2ds_v5", "GeneralPurpose")

    def azure_stage(self, *more, azure=None, known=None):
        """Runs it, and gives what was printed, how it ended, what main.bicep was given and what state.json says afterwards."""
        printed, ended, _, asked = self.run_stage(stage="azure", more=more, azure=azure, state={"azure": known} if known is not None else False, sent=(sent := {}), keep=(kept := {}))
        ended = None if ended == "None" else ended  # It stops with a plain sys.exit().
        if ended:
            self.assertIn("Nothing was changed", ended)
            self.assertEqual(sent, {})
            self.assertEqual(kept.get("azure", {}), known or {})
            self.assertFalse([said for said in asked if "--method patch" in said or " create" in said or " update" in said])
        return printed, ended, sent.get("brigalow"), kept

    def test_a_site_that_chooses_nothing_gets_what_it_always_got(self):
        for azure, known in ((None, None), (self.site(), {}), (self.site(), None)):
            printed, ended, given, kept = self.azure_stage(azure=azure, known=known)
            self.assertIsNone(ended, printed)
            self.assertEqual(set(given), {"location", "databaseOwnerPassword", "internalOnly", "networkRange"})
            self.assertNotIn("azure", {name for name, value in kept.items() if value})
            self.assertNotIn("Optional parts", printed)
        # The defaults in the templates are what the template used to say outright.
        main = (pathlib.Path(deploy.__file__).parent / "main.bicep").read_text()
        for line in ("param privateRegistry bool = false", "param privateMonitor bool = false", "param firewallAddress string = ''", "param zoneRedundantDatabase bool = false",
                     "param databaseSize string = 'Standard_B1ms'", "param databaseTier string = 'Burstable'", "param databaseStorageGB int = 32"):
            self.assertIn(line + "\n", main)

    def test_running_the_azure_stage_again_undoes_nothing(self):
        hub = self.site(peerings=[self.HUB], size=self.BIG)
        options = ("--private-registry", "--private-monitor", "--firewall", "10.0.1.4", "--zone-redundant-database", "--database-storage", "128")
        printed, ended, first, kept = self.azure_stage(*options, azure=hub, known={})
        self.assertIsNone(ended, ended)
        wanted = {"privateRegistry": True, "privateMonitor": True, "firewallAddress": "10.0.1.4", "zoneRedundantDatabase": True, "databaseSize": "Standard_D2ds_v5", "databaseTier": "GeneralPurpose", "databaseStorageGB": 128}
        self.assertEqual({name: first.get(name) for name in wanted}, wanted)
        # main.bicep knows every name it's given.
        known = set(re.findall(r"(?m)^param (\w+) ", (pathlib.Path(deploy.__file__).parent / "main.bicep").read_text()))
        self.assertEqual(set(first) - known, set())
        # Somebody who only wants a new password, and knows nothing of this.
        now = self.site("brigalowabc234private", "brigalow-monitor", storage=128, mode="ZoneRedundant", size=self.BIG, route=self.OURS, peerings=[self.HUB])
        printed, ended, again, after = self.azure_stage(azure=now, known=kept["azure"])
        self.assertIsNone(ended, ended)
        self.assertEqual({name: again.get(name) for name in wanted}, wanted)
        self.assertEqual(after["azure"], kept["azure"])
        for said in ("private-registry", "firewall (10.0.1.4)", "database-storage (128)"):
            self.assertIn(said, printed)
        # The rest of state.json is left alone.
        self.assertEqual(after["org"], "org")

    def test_a_private_folder_that_doesnt_know_undoes_nothing_either(self):
        for name, azure in (("private-registry", self.site("brigalowabc234private")), ("private-monitor", self.site("brigalow-monitor")), ("firewall", self.site(route=self.OURS)),
                            ("zone-redundant-database", self.site(mode="ZoneRedundant", size=self.BIG))):
            for known in (None, {}):
                _, ended, _, _ = self.azure_stage(azure=azure, known=known)
                self.assertIn(f"--{name}: ", ended)
                self.assertIn(f"--turn-off {name} ", ended)
        # More storage is simply kept, whoever added it.
        for known in (None, {}, {"database-storage": 64}):
            _, ended, given, _ = self.azure_stage(azure=self.site(storage=256), known=known)
            self.assertIsNone(ended, ended)
            self.assertEqual(given["databaseStorageGB"], 256)

    def test_turning_an_azure_option_off(self):
        printed, ended, given, kept = self.azure_stage("--turn-off", "private-registry,private-monitor,firewall", azure=self.site("brigalowabc234private", "brigalow-monitor", route=self.OURS, peerings=[self.HUB]),
                                                       known={"private-registry": True, "private-monitor": True, "firewall": "10.0.1.4"})
        self.assertIsNone(ended, ended)
        self.assertFalse({"privateRegistry", "privateMonitor", "firewallAddress"} & set(given))
        self.assertIn("charges for it, until you delete it", printed)
        # Leaving the setting out might leave the workspace closed, so it's opened by name. Nobody else gets that.
        self.assertEqual(given["reopenMonitor"], True)
        self.assertIn("publicNetworkAccessForIngestion: privateMonitor ? 'Disabled' : 'Enabled'", (pathlib.Path(deploy.__file__).parent / "main.bicep").read_text())
        # What's left behind isn't a surprise next time.
        left = self.site("brigalowabc234private", "brigalow-monitor")
        self.assertIsNone(self.azure_stage(azure=left, known=kept["azure"])[1])
        # Our route still being there means that run didn't finish, so this one does.
        _, ended, given, _ = self.azure_stage(azure=self.site(route=self.OURS), known=kept["azure"])
        self.assertEqual((ended, {"firewallAddress", "otherRouteTable"} & set(given)), (None, set()))
        for wrong, said in (("macros", "The app stage has that one"), ("nonsense", "doesn't know nonsense"), ("database-storage", "can't make a database's storage smaller")):
            self.assertIn(said, self.azure_stage("--turn-off", wrong, azure=self.site(), known={})[1])
        self.assertIn("both uses and turns off", self.azure_stage("--private-registry", "--turn-off", "private-registry", azure=self.site(), known={})[1])
        nothing = types.SimpleNamespace(**{name.replace("-", "_"): None for name in deploy.FEATURES if name != "support"}, turn_off="firewall")
        with self.assertRaises(SystemExit) as stopped:
            deploy.check_nothing_is_lost({}, nothing)
        self.assertIn("The azure stage has that one", str(stopped.exception))

    def test_storage_never_gets_smaller(self):
        said = self.azure_stage("--database-storage", "64", azure=self.site(storage=128), known={"database-storage": 128})[1]
        self.assertIn("has 128 GB, and Azure can't make it smaller", said)
        _, ended, given, kept = self.azure_stage("--database-storage", "512", azure=self.site(storage=128), known={"database-storage": 128})
        self.assertEqual((ended, given["databaseStorageGB"], kept["azure"]), (None, 512, {"database-storage": 512}))
        for wrong in ("16", "100", "32768", "-64", "64GB", ""):
            with self.assertRaises(argparse.ArgumentTypeError):
                deploy.storage_size(wrong)

    def test_the_second_copy_of_the_database(self):
        zone = "--zone-redundant-database"
        # A new site gets it from the start. One with the small size has to move first, and a bigger size is kept.
        new = self.azure_stage(zone)[2]
        self.assertEqual((new["zoneRedundantDatabase"], new["databaseSize"], new["databaseTier"]), (True, *self.BIG))
        said = self.azure_stage(zone, azure=self.site(), known={})[1]
        self.assertIn("-n brigalow-pg-abc234 --tier GeneralPurpose --sku-name Standard_D2ds_v5", said)
        bigger = ("Standard_E4ds_v5", "MemoryOptimized")
        given = self.azure_stage(zone, azure=self.site(size=bigger), known={})[2]
        self.assertEqual((given["databaseSize"], given["databaseTier"]), bigger)
        self.assertIn("same data centre", self.azure_stage(zone, azure=self.site(size=self.BIG, mode="SameZone"), known={})[1])
        self.assertIn("needs Australia East", self.azure_stage(zone, azure={" group show -n": {"location": "australiasoutheast"}})[1])
        # The small size can't have a second copy, so that goes first.
        off = ("--turn-off", "zone-redundant-database")
        self.assertIn("--zonal-resiliency Disabled", self.azure_stage(*off, azure=self.site(size=self.BIG, mode="ZoneRedundant"), known={"zone-redundant-database": True})[1])
        _, ended, given, kept = self.azure_stage(*off, azure=self.site(size=self.BIG), known={"zone-redundant-database": True})
        self.assertEqual((ended, "databaseSize" in given, kept["azure"]), (None, False, {"zone-redundant-database": False}))

    def moved_stage(self, *more, first=None, restored=None, chosen=None, version="2.93.0", stage="azure", statuses=()):
        """On a site that uses a restored database. `first` is the template's own, or nothing if somebody deleted it."""
        azure = self.site(**first) if first is not None else {"resource list": [{"type": "Microsoft.KeyVault/vaults", "name": "brigalow-kv-abc234"}]}
        azure |= {"flexibleServers/restored?": lambda said, how: restored if "--method get" in said else {}, "az version": {"azure-cli": version}}
        return self.run_stage(*statuses, stage=stage, more=more, azure=azure, state={"database_server": "restored", "azure": chosen or {}}, sent=self.sent, keep=self.kept, runs=(None, None))

    @staticmethod
    def server(tier="Burstable", storage=32, mode="Disabled"):
        return {"name": "restored", "sku": {"name": "x", "tier": tier}, "properties": {"storage": {"storageSizeGB": storage}, "highAvailability": {"mode": mode}}}

    def setUp(self):
        self.sent, self.kept = {}, {}

    def test_a_restored_database_isnt_the_one_the_template_changes(self):
        for option in (("--database-storage", "64"), ("--zone-redundant-database",)):
            printed, ended, _, asked = self.moved_stage(*option, first={}, restored=self.server())
            self.assertIn("Nothing was changed. This site uses the database restored", ended)
            self.assertIn("-n restored --storage-size", ended)
            self.assertNotIn("brigalow-pg-abc234", ended)
            self.assertFalse([said for said in asked if "deployment group create" in said])

    def test_what_was_chosen_for_the_first_database_isnt_claimed_for_a_restored_one(self):
        chosen = {"zone-redundant-database": True, "database-storage": 128, "private-registry": True}
        # The first one keeps its copy until somebody removes it. The one in use has none, and is told how to get one.
        printed, ended, _, _ = self.moved_stage(first={"storage": 128, "mode": "ZoneRedundant", "size": self.BIG}, restored=self.server("GeneralPurpose", 128), chosen=chosen)
        self.assertEqual(ended, "None")
        given = self.sent["brigalow"]
        self.assertEqual([given.get(name) for name in ("zoneRedundantDatabase", "databaseSize", "databaseStorageGB")], [True, "Standard_D2ds_v5", 128])
        self.assertIn("parts that are on: private-registry\n", printed)
        self.assertIn("-n restored --zonal-resiliency Enabled", printed)
        self.assertIn("-n brigalow-pg-abc234 --zonal-resiliency Disabled", printed)
        self.assertNotIn("-n restored --zonal-resiliency Disabled", printed)
        # If somebody deleted the first one, the template makes it again. It gets the small size, and no copy.
        self.setUp()
        printed, ended, _, _ = self.moved_stage(restored=self.server(), chosen=chosen)
        self.assertEqual((ended, {"zoneRedundantDatabase", "databaseSize", "databaseTier", "databaseStorageGB"} & set(self.sent["brigalow"])), ("None", set()))
        for command in ("--storage-size 128", "--tier GeneralPurpose --sku-name Standard_D2ds_v5", "--zonal-resiliency Enabled"):
            self.assertIn("-n restored " + command, printed)
        # One that has it all isn't told again. The choice is kept, in case the site goes back.
        printed = self.moved_stage(first={}, restored=self.server("GeneralPurpose", 256, "ZoneRedundant"), chosen=chosen)[0]
        self.assertNotIn("-n restored", printed)
        self.assertEqual(self.kept["azure"], chosen)

    def test_turning_the_second_copy_off_names_the_right_server(self):
        off, chosen = ("--turn-off", "zone-redundant-database"), {"zone-redundant-database": True}
        printed, ended, _, _ = self.moved_stage(*off, first={"mode": "ZoneRedundant", "size": self.BIG}, restored=self.server("GeneralPurpose"), chosen=chosen)
        self.assertEqual((ended, self.kept["azure"]), ("None", {"zone-redundant-database": False}))
        self.assertIn("-n brigalow-pg-abc234 --zonal-resiliency Disabled", printed)
        self.assertNotIn("-n restored", printed)
        printed = self.moved_stage(*off, first={}, restored=self.server("GeneralPurpose", mode="ZoneRedundant"), chosen=chosen)[0]
        self.assertIn("-n restored --zonal-resiliency Disabled", printed)
        self.assertNotIn("-n brigalow-pg-abc234", printed)

    def test_moving_to_a_restored_database_says_what_it_lacks(self):
        printed, ended, _, _ = self.moved_stage("--server", "restored", stage="use-restored", statuses=("Succeeded", "Succeeded"), restored=self.server(), chosen={"zone-redundant-database": True})
        self.assertIsNone(ended, printed)
        self.assertIn("-n restored --zonal-resiliency Enabled", printed)
        self.assertNotIn("zonal-resiliency", self.moved_stage("--server", "restored", stage="use-restored", statuses=("Succeeded", "Succeeded"), restored=self.server())[0])

    def test_an_older_azure_cli_gets_the_option_it_knows(self):
        for version, on, off in (("2.87.0", "--zonal-resiliency Enabled", "--zonal-resiliency Disabled"), ("2.86.1", "--high-availability ZoneRedundant", "--high-availability Disabled"),
                                 ("3.1.0", "--zonal-resiliency Enabled", "--zonal-resiliency Disabled"), (None, "--zonal-resiliency Enabled", "--zonal-resiliency Disabled")):
            self.assertEqual((deploy.second_copy_flag(version, True), deploy.second_copy_flag(version, False)), (on, off))
        printed = self.moved_stage(first={}, restored=self.server(), chosen={"zone-redundant-database": True}, version="2.80.0")[0]
        self.assertIn("-n restored --high-availability ZoneRedundant", printed)

    def test_a_firewall_that_cant_be_reached_never_gets_the_route(self):
        for azure, address, said in ((None, "10.0.1.4", "isn't connected"), (self.site(), "10.0.1.4", "isn't connected"), (self.site(peerings=[{**self.HUB, "peeringState": "Initiated"}]), "10.0.1.4", "isn't connected"),
                                     (self.site(peerings=[self.HUB]), "10.1.1.4", "isn't connected"), (self.site(peerings=[self.HUB]), "10.60.9.4", "inside Brigalow's own network"),
                                     (self.site(peerings=[self.HUB]), "203.0.113.4", "isn't connected"), (self.site(peerings=[self.HUB]), "8.8.8.8", "isn't a private address"), (self.site(), "hub", "isn't an address")):
            self.assertIn(said, self.azure_stage("--firewall", address, azure=azure)[1], address)

    def test_somebody_elses_route_table_is_left_alone(self):
        for known in (None, {}, {"firewall": False}):
            printed, ended, given, _ = self.azure_stage(azure=self.site(route=self.THEIRS), known=known)
            self.assertEqual((ended, given["otherRouteTable"], "firewallAddress" in given), (None, self.THEIRS["id"], False))
            self.assertIn("route table, spokes, is on the website's subnet. It was left there", printed)
        # One with our name in another group isn't ours either.
        same_name = {"id": self.OURS["id"].replace("/G/", "/rg-hub/")}
        self.assertEqual(self.azure_stage(azure=self.site(route=same_name), known={})[2]["otherRouteTable"], same_name["id"])
        # It's never replaced, whether the firewall is asked for now or was before.
        for more, known in ((("--firewall", "10.0.1.4"), {}), ((), {"firewall": "10.0.1.4"})):
            self.assertIn("already has the route table spokes", self.azure_stage(*more, azure=self.site(route=self.THEIRS, peerings=[self.HUB]), known=known)[1])
        _, ended, given, kept = self.azure_stage("--turn-off", "firewall", azure=self.site(route=self.THEIRS), known={"firewall": "10.0.1.4"})
        self.assertEqual((ended, given["otherRouteTable"], kept["azure"]), (None, self.THEIRS["id"], {"firewall": False}))

    def connections(self, *times, fail=False, more=(), state=None):
        """Runs the azure stage while the peerings that Azure knows about change. None is Azure not answering."""
        left = list(times)
        def networks(said, how):
            now = left.pop(0) if len(left) > 1 else left[0]
            return None if now is None else self.site(peerings=[{**self.HUB, "name": name} for name in now])["network vnet list"]
        azure = self.site() | {"network vnet list": networks} | ({"deployment group create": None} if fail else {})
        self.kept = {}
        return self.run_stage(stage="azure", more=more, azure=azure, state=state or True, keep=self.kept)[:2]

    def test_a_lost_connection_is_never_forgotten(self):
        self.assertNotIn("lost", self.connections(["to-hub"], ["to-hub"])[0])
        self.assertNotIn("lost_connections", self.kept)
        printed, _ = self.connections(["to-hub", "to-other"], ["to-other"])
        self.assertIn("lost its connection to another network: to-hub.", printed)
        self.assertEqual(self.kept["lost_connections"], ["to-hub"])
        # Azure drops it, and then something else fails.
        printed, ended = self.connections(["to-hub"], [], fail=True)
        self.assertIn("failed", ended)
        self.assertIn("lost its connection to another network: to-hub.", printed)
        self.assertIn("password in Key Vault may not be the one the database has", printed)
        # The next run still knows, and goes on saying so until it's back, or somebody says it's meant.
        state = {"lost_connections": self.kept["lost_connections"]}
        self.assertEqual(state, {"lost_connections": ["to-hub"]})
        self.assertIn("--connection-gone to-hub", self.connections([], [], state=state)[0])
        self.assertEqual(self.kept["lost_connections"], ["to-hub"])
        self.assertNotIn("lost", self.connections(["to-hub"], ["to-hub"], state=state)[0])
        self.assertNotIn("lost_connections", self.kept)
        self.assertNotIn("lost", self.connections([], [], state=state, more=("--connection-gone", "to-hub"))[0])
        self.assertNotIn("lost_connections", self.kept)
        self.assertIn("doesn't know to-hbu. It can be: to-hub", self.connections([], [], state=state, more=("--connection-gone", "to-hbu"))[1])
        # No answer isn't the same as still connected.
        self.assertIn("Azure didn't say", self.connections(["to-hub"], None)[0])
        self.assertEqual(self.kept["lost_connections"], ["to-hub"])

    def test_azure_options_only_work_in_the_azure_stage(self):
        for option in (("--private-registry",), ("--private-monitor",), ("--firewall", "10.0.1.4"), ("--zone-redundant-database",), ("--database-storage", "64")):
            _, ended, _, asked = self.run_stage(stage="app", more=option)
            self.assertIn(f"{option[0]} only works with --stage azure", ended)
            self.assertEqual(asked, [])

    def test_choices_made_before_the_keys_are_kept(self):
        # A new site runs the azure stage first, so its choices are all that state.json has when prepare runs.
        only = {"azure": {"private-registry": True}}
        with tempfile.TemporaryDirectory() as folder:
            os.chmod(folder, 0o700)
            file = pathlib.Path(folder) / "state.json"
            file.write_text(json.dumps(only))
            # The later --work wins.
            printed, ended, _, _ = self.run_stage(stage="prepare", state=False, more=("--work", folder), azure={"resource show": None, "credential generate": {"passwords": [{"value": "x"}]}},
                                                  extra={"containerInstancesRole": "r"})
            self.assertIsNone(ended, printed)
            state = json.loads(file.read_text())
            self.assertEqual((state["azure"], state["lock_after"]), (only["azure"], 15))
            self.assertTrue({"org", "project", "script_key", "file_key"} <= set(state))
            # With keys in the vault, that isn't a new site. It's an old one whose folder was lost.
            file.write_text(json.dumps(only))
            for stage, said in (("prepare", "already has signing keys"), ("app", "only partly filled in"), ("migrate", "only partly filled in")):
                _, ended, _, asked = self.run_stage(stage=stage, state=False, more=("--work", folder))
                self.assertIn(said, ended)
                self.assertFalse([one for one in asked if " show " not in one], stage)
                self.assertEqual(json.loads(file.read_text()), only)

    PRIVATE = {"privateRegistryName": "closed", "privateRegistryServer": "closed.example", "monitorScope": ""}

    def test_jobs_fetch_from_the_private_registry(self):
        printed, ended, _, asked = self.run_stage("Succeeded", extra=self.PRIVATE, sent=(sent := {}))
        self.assertIsNone(ended, printed)
        self.assertEqual((sent["db-migrate"]["image"], sent["db-migrate"]["registryServer"]), ("closed.example/brigalow@sha256:0", "closed.example"))
        copy = next(said for said in asked if "acr import" in said)
        self.assertIn("-n closed --registry /subscriptions/s/resourceGroups/g/providers/Microsoft.ContainerRegistry/registries/registryName --source brigalow@sha256:0 -t brigalow:1 --force", copy)
        # Nothing outside the network can ask the closed one a question.
        self.assertFalse([said for said in asked if "repository show -n closed" in said])
        # The tools that get the owner's password are copied once, as the same exact image.
        printed, ended, _, asked = self.run_stage("Succeeded", stage="check-restore", more=("--server", "restored"), extra=self.PRIVATE, sent=(sent := {}))
        self.assertIsNone(ended, printed)
        self.assertEqual(sent["db-check"]["image"], "closed.example/postgres@" + deploy.POSTGRES)
        self.assertEqual(len([said for said in asked if "acr import" in said]), 1)
        # Without one, nothing is copied.
        _, _, _, asked = self.run_stage("Succeeded", extra={name: "" for name in self.PRIVATE}, sent=(sent := {}))
        self.assertEqual((sent["db-migrate"]["image"], [said for said in asked if "acr import" in said]), ("registryServer/brigalow@sha256:0", []))

    WORKSPACE = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-security/providers/Microsoft.OperationalInsights/workspaces/security-logs"

    def app_stage(self, *more, extra=None, azure=None, had=None, keep=None, stage="app"):
        """`had` is what the private folder knows from before, and `keep` collects what it knows afterwards."""
        ids = {name: f"0000000{i}-0000-4000-8000-000000000000" for i, name in enumerate(("client_id", "admins", "custodians", "submitters", "approvers"))}
        with tempfile.TemporaryDirectory() as folder:
            os.chmod(folder, 0o700)
            here = pathlib.Path(folder)
            (here / "entra.json").write_text(json.dumps(ids))
            (here / "state.json").write_text(json.dumps({name: name for name in ("org", "project", "script_key", "file_key", "vault_label")} | (had or {})))
            subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "/dev/null", "-out", str(here / "root.pem"), "-days", "1", "-subj", "/CN=Example"],
                           check=True, capture_output=True)
            made = {"vaultUrl": "https://vault.example/", "identityClientId": "c", "identityId": "/x/brigalow-id", "sandboxSubnetId": "subnet", "domain": "site.example", "monitorScope": ""}
            printed, ended, _, asked = self.run_stage(stage=stage, state=False, more=("--work", folder, "--entra", str(here / "entra.json"), *more), extra=made | (extra or {}), sent=(sent := {}),
                                                      azure={"account show": {"tenantId": "t"}, "containerapp show": {"newest": "1", "ready": "1"},
                                                             "-n brigalow-sentinel ": {"endpoint": {"value": "https://dce.example"}, "ruleId": {"value": "dcr-1"}}} | (azure or {}))
            if keep is not None:
                keep.clear()
                keep.update(json.loads((here / "state.json").read_text()))
        return printed, ended, sent, asked

    PAYROLL = {"name": "payroll", "project": "000000a1-0000-4000-8000-000000000000", "auto_policy": "payroll-auto", "review_policy": "payroll-review", "without_review": "plain"}
    FINANCE = {"name": "finance", "project": "000000a2-0000-4000-8000-000000000000", "auto_policy": "scripts-auto", "review_policy": "scripts-review", "without_review": "nothing",
               "macros": True, "programs": True, "program_policy": "programs-two"}

    def with_projects(self, entries, *more, vault=(), **how):
        """A run with these further projects, and a vault with these keys in it. Also returns the settings it sent, and the keys it made."""
        there = set(vault)
        def made(said, sent):
            there.add(json.loads(sent["input"])["parameters"]["keyName"]["value"])
            return {}
        answers = {"-n brigalow-key-": made, "--resource-type keys": lambda said, _: {"keyUriWithVersion": "https://vault.example/keys/a/1"} if said.split(" -n ")[1].split()[0] in there | {"script-signing", "file-signing"} else None}
        with tempfile.TemporaryDirectory() as folder:
            file = pathlib.Path(folder) / "projects.json"
            file.write_text(entries if isinstance(entries, str) else json.dumps(entries))
            option = () if entries is None else ("--projects", str(file))
            printed, ended, sent, asked = self.app_stage(*option, *more, azure=answers, **how)
        config = tomllib.loads(sent["brigalow-app"]["config"]) if "brigalow-app" in sent else None
        return printed, ended, config, sent, there - set(vault), asked

    def changed_nothing(self, asked, sent):
        self.assertEqual(sent, {})
        self.assertFalse([call for call in asked if any(f" {word} " in call for word in ("create", "update", "import", "delete"))], asked)

    def test_a_site_with_one_project_keeps_its_settings(self):
        printed, ended, config, sent, made, _ = self.with_projects(None, keep=(kept := {}))
        self.assertIsNone(ended)
        self.assertIn('''registry_username = "sandbox-pull"

[[intake.bindings]]
org = "org"
project = "project"
auto_policy = "scripts-auto"
review_policy = "scripts-review"
macros = false
programs = false
without_review = "plain"
''', sent["brigalow-app"]["config"])
        self.assertEqual([(key["id"], key["project"], key["key_name"]) for key in config["key_vault"]["bindings"]], [("script_key", "project", "script-signing"), ("file_key", "project", "file-signing")])
        self.assertEqual((made, [name for name in kept if "projects" in name], "besides the first" in printed), (set(), [], False))

    def test_three_projects_each_have_a_key_and_policies(self):
        # AT-DEP-02.
        printed, ended, config, sent, made, asked = self.with_projects([self.PAYROLL, self.FINANCE], keep=(kept := {}))
        self.assertIsNone(ended, printed)
        uploads = config["intake"]["bindings"]
        self.assertEqual([one["project"] for one in uploads], ["project", self.PAYROLL["project"], self.FINANCE["project"]])
        self.assertEqual(uploads[1], {"org": "org", "macros": False, "programs": False, **{name: value for name, value in self.PAYROLL.items() if name != "name"}})
        self.assertEqual(uploads[2], {"org": "org", **{name: value for name, value in self.FINANCE.items() if name != "name"}})
        self.assertEqual(made, {"script-signing-payroll", "script-signing-finance"})
        keys = {key["key_name"]: key for key in config["key_vault"]["bindings"]}
        self.assertEqual(len({key["id"] for key in keys.values()}), 4)
        for one in (self.PAYROLL, self.FINANCE):
            key = keys["script-signing-" + one["name"]]
            self.assertEqual((key["project"], key["purpose"]), (one["project"], "intake"))
            self.assertEqual(key["id"], kept["projects"][one["project"]]["script_key"])
            self.assertIn(key["id"], printed)
        # The key is in the vault before the site starts with it, or it wouldn't start.
        order = [next(i for i, call in enumerate(asked) if name in call and " create " in call) for name in ("brigalow-key-script-signing-payroll", "-n brigalow-app ")]
        self.assertEqual(order, sorted(order))
        # An earlier version knows each of these settings, apart from the ones that are left out unless somebody chose them.
        names = set(re.findall(r"(?m)^(\w+) = ", sent["brigalow-app"]["config"]))
        self.assertEqual(names - KNOWN_TO_1_80, {"without_review", "program_policy"})
        # The same again makes nothing new, and the IDs stay.
        before = json.loads(json.dumps(kept))
        _, ended, config, _, made, _ = self.with_projects([self.PAYROLL, self.FINANCE], vault=made, had=kept, keep=kept)
        self.assertEqual((ended, made, kept), (None, set(), before))

    def test_a_project_can_come_later_and_go_again(self):
        _, ended, _, _, vault, _ = self.with_projects([self.PAYROLL], keep=(kept := {}))
        self.assertIsNone(ended)
        mine = kept["projects"][self.PAYROLL["project"]]["script_key"]
        _, ended, config, _, made, _ = self.with_projects([self.PAYROLL, self.FINANCE], vault=vault, had=kept, keep=kept)
        self.assertEqual((ended, made, len(config["intake"]["bindings"])), (None, {"script-signing-finance"}, 3))
        vault |= made
        before = json.loads(json.dumps(kept))
        # One that's missing from the file, the whole option left out, and a name that means nothing. Nobody loses uploads by accident.
        for entries, more, said in (([self.FINANCE], (), "payroll: " + self.PAYROLL["project"]), (None, (), "--projects: uploads to every project besides the first one"),
                                    ([self.FINANCE], ("--project-gone", "pay"), "doesn't know pay. It can be: finance, payroll"), ([self.PAYROLL, self.FINANCE], ("--project-gone", "payroll"), "Do one or the other")):
            _, ended, _, sent, _, asked = self.with_projects(entries, *more, vault=vault, had=kept, keep=kept)
            self.assertIn(said, ended)
            self.changed_nothing(asked, sent)
            self.assertEqual(kept, before)
        # On purpose. Its key is disconnected as well, and the others stay.
        _, ended, config, _, _, _ = self.with_projects([self.FINANCE], "--project-gone", "payroll", vault=vault, had=kept, keep=kept)
        self.assertEqual((ended, [one["project"] for one in config["intake"]["bindings"]]), (None, ["project", self.FINANCE["project"]]))
        self.assertNotIn(mine, [key["id"] for key in config["key_vault"]["bindings"]])
        # Only that once.
        self.assertIsNone(self.with_projects([self.FINANCE], vault=vault, had=kept, keep=kept)[1])
        # If it comes back, it has the key that Brigalow knows already, also under another name.
        _, ended, config, _, made, _ = self.with_projects([self.FINANCE, {**self.PAYROLL, "name": "pay-office"}], vault=vault, had=kept, keep=kept)
        self.assertEqual((ended, made), (None, set()))
        self.assertIn((mine, "script-signing-payroll"), [(key["id"], key["key_name"]) for key in config["key_vault"]["bindings"]])
        # And all of them.
        _, ended, config, _, _, _ = self.with_projects(None, "--turn-off", "projects", vault=vault, had=kept, keep=kept)
        self.assertEqual((ended, len(config["intake"]["bindings"]), len(config["key_vault"]["bindings"]), kept["projects_on"]), (None, 1, 2, []))

    def test_a_wrong_id_can_be_corrected(self):
        wrong = {**self.PAYROLL, "project": "000000a9-0000-4000-8000-000000000000"}
        _, _, _, _, vault, _ = self.with_projects([wrong], keep=(kept := {}))
        # The tool can't know which of the two is right, so it asks first.
        self.assertIn("--project-gone payroll", self.with_projects([self.PAYROLL], vault=vault, had=kept)[1])
        _, ended, config, _, made, _ = self.with_projects([self.PAYROLL], "--project-gone", "payroll", vault=vault, had=kept, keep=kept)
        self.assertEqual((ended, made), (None, {"script-signing-payroll-2"}))
        self.assertEqual([(key["key_name"], key["project"]) for key in config["key_vault"]["bindings"]][2:], [("script-signing-payroll-2", self.PAYROLL["project"])])
        self.assertEqual([one["project"] for one in config["intake"]["bindings"]], ["project", self.PAYROLL["project"]])
        # The next key for the same name has another number, and a run with nothing new makes none.
        self.assertEqual(self.with_projects([self.PAYROLL], vault=vault | made, had=kept)[4], set())
        # Its key can be replaced by that name. The old entry has the same one, and isn't meant.
        self.assertEqual(deploy.project_called(kept, "payroll"), self.PAYROLL["project"])
        with self.assertRaises(SystemExit) as stopped:
            deploy.project_called(kept, "finance")
        self.assertIn("It can be: payroll. Leave", str(stopped.exception))

    def test_a_name_can_be_used_again(self):
        _, _, _, _, vault, _ = self.with_projects([self.PAYROLL, self.FINANCE], keep=(kept := {}))
        new = {**self.FINANCE, "name": "payroll"}
        # Finance takes over the name of a project that was taken out. Somebody who replaces a key by name means the one that's here.
        _, ended, _, _, _, _ = self.with_projects([new], "--project-gone", "payroll", vault=vault, had=kept, keep=kept)
        self.assertEqual((ended, deploy.project_called(kept, "payroll")), (None, self.FINANCE["project"]))
        # With nothing left that people upload to, a name that two had stays unclear.
        _, ended, _, _, _, _ = self.with_projects(None, "--turn-off", "projects", vault=vault, had=kept, keep=kept)
        with self.assertRaises(SystemExit):
            deploy.project_called(kept, "payroll")

    def test_a_mistake_in_the_projects_file_changes_nothing(self):
        first = "000000f0-0000-4000-8000-000000000000"
        one, other = self.PAYROLL, self.FINANCE
        without = lambda name: {key: value for key, value in one.items() if key != name}
        many = [{**one, "name": f"team-{n}", "project": f"{n:08x}-0000-4000-8000-000000000000"} for n in range(1, deploy.MOST_PROJECTS + 2)]
        for entries, said in (("[", "isn't JSON"), ([], "a list"), ({"a": 1}, "a list"), ([one, other, one], "payroll and payroll have the same project"), ([one, {**other, "project": one["project"].upper()}], "finance and payroll have the same project"),
                              ([one, {**other, "name": "payroll"}], "two projects are called payroll"), ([{**one, "project": first}], "the ID of the first project"), ([{**one, "project": "Payroll"}], "'Payroll' isn't one"), ([{**one, "project": 7}], "isn't one"),
                              ([{**one, "review_policy": "payroll-auto"}], "for both auto_policy and review_policy"), ([{**one, "auto_policy": "Payroll Auto"}], "one policy in auto_policy"),
                              ([{**other, "program_policy": "scripts-auto"}], "program_policy can't be scripts-auto"), ([{**one, "macro_policy": "m"}], "macro_policy needs macros as well"), ([{**other, "macro_policy": 1}], "one policy in macro_policy"),
                              ([{**one, "macros": "true"}], "without quotes"), ([{**one, "without_review": "all"}], "'all' for without_review"), ([without("without_review")], "payroll needs without_review"), ([without("name")], "entry 1 needs a short name"),
                              ([{**one, "name": "Pay roll"}], "entry 1 needs a short name"), ([{**one, "programms": True}], "programms, which this doesn't know"), (["payroll"], "entry 1 needs a short name"), (many, f"{deploy.MOST_PROJECTS} is the most")):
            _, ended, _, sent, _, asked = self.with_projects(entries, had={"project": first}, keep=(kept := {}))
            self.assertIn("Nothing was changed", ended)
            self.assertIn(said, ended)
            self.changed_nothing(asked, sent)
            self.assertNotIn("projects", kept)
        self.assertIsNone(self.with_projects(many[:-1])[1])
        # A key that the vault has and the private folder doesn't know: Brigalow would have it under another ID.
        _, ended, _, sent, _, asked = self.with_projects([one], vault={"script-signing-payroll"})
        self.assertIn("an older copy of the private folder", ended)
        self.changed_nothing(asked, sent)
        # A run that stopped after the IDs were written down goes on with them.
        had = {"projects": {one["project"]: {"name": "payroll", "script_key": "id-from-before", "script_key_name": "script-signing-payroll"}}}
        for vault in ((), {"script-signing-payroll"}):
            _, ended, config, _, _, _ = self.with_projects([one], vault=vault, had=had)
            self.assertIsNone(ended)
            self.assertIn("id-from-before", [key["id"] for key in config["key_vault"]["bindings"]])
        for stage, option in (("app", "--for-project"), ("new-key", "--project-gone")):
            self.assertIn("only works with", self.app_stage(option, "payroll", stage=stage)[1])

    def test_a_teams_key_can_be_replaced(self):
        _, _, _, _, vault, _ = self.with_projects([self.PAYROLL, self.FINANCE], keep=(kept := {}))
        old = kept["projects"][self.PAYROLL["project"]]["script_key"]
        for more, said in ((("--for-project", "hr", "--key-name", "x"), "doesn't know hr. It can be: finance, payroll"), (("--for-project", "payroll", "--key-name", "script-signing-finance"), "used before"), (("--for-project", "payroll", "--key-name", "script-signing"), "used before"),
                           (("--key-name", "script-signing-payroll"), "used before")):
            self.assertIn(said, self.app_stage(*more, stage="new-key", had=kept)[1])
        printed, ended, _, _ = self.app_stage("--for-project", "payroll", "--key-name", "payroll-2028", stage="new-key", had=kept, keep=kept)
        self.assertIsNone(ended)
        new = kept["projects"][self.PAYROLL["project"]]["next_script_key"]["id"]
        self.assertIn(new, printed)
        self.assertNotIn("next_script_key", kept)
        bound = lambda: {key["id"]: key["project"] for key in self.with_projects([self.PAYROLL, self.FINANCE], vault=vault | {"payroll-2028"}, had=kept)[2]["key_vault"]["bindings"]}
        both = bound()
        self.assertEqual((both[old], both[new], len(both)), (self.PAYROLL["project"], self.PAYROLL["project"], 5))
        printed, ended, _, _ = self.app_stage("--for-project", "payroll", stage="finish-key", had=kept, keep=kept)
        self.assertIsNone(ended)
        self.assertIn("payroll-2028 is now the only script key of payroll", printed)
        self.assertNotIn(old, bound())
        self.assertEqual(bound()[new], self.PAYROLL["project"])

    def test_a_teams_build_sends_to_its_own_project(self):
        github = {"name": "github", "issuer": "https://token.actions.githubusercontent.com", "jwks_url": "https://token.actions.githubusercontent.com/.well-known/jwks"}
        trust = lambda name, number: [{"repository": f"acme/{name}", "repository_id": str(number), "ref": "refs/heads/main", "workflow_ref": f"acme/{name}/.github/workflows/sign.yml@refs/heads/main", "ref_protected": "true"}]
        policy, theirs = "000000b1-0000-4000-8000-000000000000", "000000b2-0000-4000-8000-000000000000"
        with tempfile.TemporaryDirectory() as folder:
            file = pathlib.Path(folder) / "pipelines.json"
            file.write_text(json.dumps([{**github, "policy": policy, "trust": trust("scripts", 1), "projects": [{"project": self.PAYROLL["project"], "policy": theirs, "trust": trust("payroll", 2)}]}]))
            printed, ended, _, sent, vault, _ = self.with_projects([self.PAYROLL], "--pipelines", str(file), keep=(kept := {}))
            self.assertIsNone(ended)
            rules = json.loads(sent["brigalow-app"]["identityConfig"])["authorities"][1]["workloads"]
            self.assertEqual([(one["project"], one["policy"], one["claims"]["repository"]) for one in rules], [("project", policy, "acme/scripts"), (self.PAYROLL["project"], theirs, "acme/payroll")])
            self.assertIn("acme/payroll, refs/heads/main, to payroll", printed)
            # Taking the project out and leaving its build in would only refuse the build, later. It's said now.
            _, ended, _, sent, _, asked = self.with_projects(None, "--turn-off", "projects", "--pipelines", str(file), vault=vault, had=kept)
            self.assertIn("this site has only the first project", ended)
            self.changed_nothing(asked, sent)

    def test_a_group_for_a_project_without_uploads_is_pointed_out(self):
        with tempfile.TemporaryDirectory() as folder:
            file = pathlib.Path(folder) / "teams.json"
            said = []
            for project in (self.PAYROLL["project"], self.FINANCE["project"]):
                file.write_text(json.dumps([{"group": "0000000a-0000-4000-8000-000000000000", "role": "approver", "project": project}]))
                printed, ended, *_ = self.with_projects([self.PAYROLL], "--teams", str(file))
                self.assertIsNone(ended)
                said.append("Check the --teams file" in printed)
        self.assertEqual(said, [False, True])

    def test_several_timestamp_services_keep_their_order_and_their_own_certificates(self):
        with tempfile.TemporaryDirectory() as folder:
            places = []
            for name in ("one", "two", "three", "four", "five"):
                place = pathlib.Path(folder) / name
                place.mkdir()
                (place / "url").write_text(f"https://{name}.example/ts\n")
                for part in ("signer", "root"):
                    (place / f"{part}.pem").write_text(f"{name} {part}")
                places.append(str(place))
            def sent(*chosen):
                printed, ended, sent, _ = self.app_stage(*(word for place in chosen for word in ("--tsa", place)))
                self.assertIsNone(ended, printed)
                app = sent["brigalow-app"]
                return tomllib.loads(app["config"]).get("tsa"), {f"/run/brigalow/{c['name']}.pem": c["value"] for c in app["certificates"]}
            self.assertIsNone(sent()[0])
            # One is written as it always was, so an earlier version can read it.
            one, files = sent(places[0])
            self.assertEqual(one, {"url": "https://one.example/ts", "signer_file": "/run/brigalow/tsa-signer.pem", "anchors": ["/run/brigalow/tsa-root.pem"]})
            self.assertEqual((files[one["signer_file"]], files[one["anchors"][0]]), ("one signer", "one root"))
            several, files = sent(*places[:4])
            self.assertEqual([t["url"] for t in several], [f"https://{name}.example/ts" for name in ("one", "two", "three", "four")])
            for name, service in zip(("one", "two", "three", "four"), several):
                self.assertEqual((files[service["signer_file"]], [files[a] for a in service["anchors"]]), (f"{name} signer", [f"{name} root"]))
            # Each mistake stops it before Azure is asked to change anything.
            (pathlib.Path(places[4]) / "root.pem").unlink()
            for wrong, said in ((places, "four times"), ((places[0], places[0]), "somebody else's"), ((places[0], places[4]), "root.pem")):
                _, ended, sent_to, asked = self.app_stage(*(word for place in wrong for word in ("--tsa", place)))
                self.assertIn(said, str(ended))
                self.assertEqual(sent_to, {})
                self.assertFalse([one for one in asked if " create " in one or " update " in one or " import " in one], asked)

    def test_the_site_fetches_from_the_private_registry_and_sandboxes_dont(self):
        printed, ended, sent, asked = self.app_stage(extra=self.PRIVATE)
        self.assertIsNone(ended, printed)
        app = sent["brigalow-app"]
        self.assertEqual((app["image"], app["registryServer"]), ("closed.example/brigalow@sha256:0", "closed.example"))
        # A sandbox has no identity, so Azure wouldn't let it use the closed one.
        scanner = tomllib.loads(app["config"])["intake"]["scanner"]
        self.assertEqual((scanner["registry_server"], scanner["image"]), ("registryServer", "registryServer/brigalow-sandbox@sha256:0"))
        self.assertFalse([said for said in asked if "acr import" in said and "sandbox" in said])

    def test_where_the_audit_log_goes(self):
        sent = self.app_stage("--sentinel")[2]
        self.assertEqual(sent["brigalow-sentinel"], {"location": "australiaeast", "workspaceName": "workspaceName", "identityName": "brigalow-id"})
        columns = [{"name": c["name"], "type": c["type"]} for c in deploy.COLUMNS]
        table = {"properties": {"provisioningState": "Succeeded", "schema": {"columns": columns}}}
        there = {"workspaces/security-logs?": {"location": "Australia East"}, "/tables/Brigalow_CL?": table}
        printed, ended, sent, _ = self.app_stage("--sentinel", "--sentinel-workspace", self.WORKSPACE, extra={"monitorScope": "brigalow-monitor"}, azure=there)
        self.assertIsNone(ended, printed)
        self.assertEqual((sent["brigalow-sentinel"]["securityWorkspaceId"], sent["brigalow-sentinel"]["privateScope"]), (self.WORKSPACE, "brigalow-monitor"))
        known = set(re.findall(r"(?m)^param (\w+) ", (pathlib.Path(deploy.__file__).parent / "sentinel.bicep").read_text()))
        self.assertEqual(set(sent["brigalow-sentinel"]) - known, set())
        self.assertIn("loadJsonContent('sentinel-columns.json')", (pathlib.Path(deploy.__file__).parent / "sentinel.bicep").read_text())
        # Their workspace's resource group is never asked to run a template. That would need a role on all of it.
        _, _, _, asked = self.app_stage("--sentinel", "--sentinel-workspace", self.WORKSPACE, azure=there)
        self.assertFalse([said for said in asked if "rg-security" in said and ("deployment" in said or "--method put" in said or "--method patch" in said)])
        for more, azure, said in ((("--sentinel-workspace", self.WORKSPACE), there, "needs --sentinel too"), (("--sentinel", "--sentinel-workspace", "security-logs"), there, "whole ID"),
                                  (("--sentinel", "--sentinel-workspace", self.WORKSPACE), {"workspaces/security-logs?": None}, "can't read it"),
                                  (("--sentinel", "--sentinel-workspace", self.WORKSPACE), {"workspaces/security-logs?": {"location": "japaneast"}}, "same region")):
            _, ended, sent, _ = self.app_stage(*more, azure=azure)
            self.assertIn("Nothing was changed", ended)
            self.assertIn(said, ended)
            self.assertEqual(sent, {})

    def table(self, *answers, refuse=False):
        """Makes the table, with what Azure says about it each time. Returns how it ended and what was sent."""
        sent, left = [], list(answers)
        def az(*args, quiet=False, parse=True, stdin=None):
            self.assertEqual(args[4], "https://management.azure.com" + self.WORKSPACE + "/tables/Brigalow_CL?api-version=2023-09-01")
            if args[2] == "get":
                return left.pop(0) if len(left) > 1 else left[0]
            if refuse:
                raise SystemExit("az rest failed: AuthorizationFailed")
            sent.append((args[2], json.loads(stdin)["properties"]))
        try:
            deploy.make_table(az, self.WORKSPACE, pause=0, checks=3)
        except SystemExit as error:
            return str(error), sent
        return None, sent

    def test_the_table_in_another_workspace(self):
        made = lambda names, state="Succeeded": {"properties": {"provisioningState": state, "retentionInDays": 365, "schema": {"columns": [{"name": name, "type": "string"} for name in names]}}}
        every = [c["name"] for c in deploy.COLUMNS]
        # A new one is made, and this waits until it's there, because the rule needs it.
        ended, sent = self.table(None, None, made(every, "Updating"), made(every))
        self.assertEqual((ended, [how for how, _ in sent]), (None, ["put"]))
        self.assertEqual(sent[0][1]["schema"], {"name": "Brigalow_CL", "columns": deploy.COLUMNS})
        # One that's there isn't touched, so how long its owners keep entries stays as it is. One from an older version only gets what it lacks.
        self.assertEqual(self.table(made(every)), (None, []))
        ended, sent = self.table(made(every[:5]), made(every))
        self.assertEqual((ended, [(how, set(what)) for how, what in sent]), (None, [("patch", {"schema"})]))
        self.assertIn("Log Analytics Contributor role on the workspace itself", self.table(None, refuse=True)[0])
        self.assertIn("still making", self.table(None, None, made(every, "Updating"))[0])

    def test_the_options_say_they_havent_been_tried(self):
        with mock.patch.object(sys, "argv", ["deploy.py", "--help"]), contextlib.redirect_stdout(io.StringIO()) as shown, self.assertRaises(SystemExit):
            deploy.main()
        about = {part.split()[0]: re.sub(r"\s+", " ", part.replace("-\n", "-")) for part in shown.getvalue().split("\n  --")[1:]}
        for name in (*deploy.AZURE_FEATURES, "database-storage", "sentinel-workspace", "projects", "teams"):
            self.assertIn("We haven't tried this in Azure yet", about[name], name)

    def test_the_documents_change_the_database_in_use(self):
        docs = pathlib.Path(deploy.__file__).parents[2] / "docs/documents/source"
        for name in ("azure/01-guide.md", "procedures/01-sops.md"):
            text = (docs / name).read_text()
            blocks = re.findall(r"(?ms)^ *```bash\n(.*?)^ *```", text)
            self.assertIn("2.87.0", text)
            for block in blocks:
                self.assertNotIn("output databaseHost |", block)
            for block in (b for b in blocks if "flexible-server update" in b and "PG=" in b):
                self.assertIn("database_server", block)
            self.assertTrue([b for b in blocks if "--zonal-resiliency" in b])

    def test_every_option_that_turns_something_on_is_remembered(self):
        source = pathlib.Path(deploy.__file__).read_text()
        for name in deploy.FEATURES:
            self.assertIn({"support": '"--support-"', "second-tsa": '"--tsa"'}.get(name, f'"--{name}"'), source, name)
        for name in deploy.AZURE_FEATURES:
            self.assertIn(f'"--{name}"', source, name)


if __name__ == "__main__":
    unittest.main()
