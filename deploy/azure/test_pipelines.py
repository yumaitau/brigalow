"""Which build systems deploy.py lets an operator trust. Never contacts Azure or a build system."""
import copy
import unittest
from pipelines import authorities, had_before, not_asked, to_protect

ORG, PROJECT, POLICY = ("%s0000000-0000-4000-8000-000000000000" % n for n in "123")
GITHUB = {"name": "github", "issuer": "https://token.actions.githubusercontent.com",
          "jwks_url": "https://token.actions.githubusercontent.com/.well-known/jwks", "policy": POLICY,
          "trust": [{"repository": "acme/scripts", "repository_id": "42", "ref": "refs/heads/main",
                     "workflow_ref": "acme/scripts/.github/workflows/sign.yml@refs/heads/main", "ref_protected": "true"}]}


class Pipelines(unittest.TestCase):
    def refused(self, says, change, further=None):
        systems = [copy.deepcopy(GITHUB)]
        systems = change(systems) or systems
        with self.assertRaises(SystemExit) as stopped:
            authorities(systems, ORG, PROJECT, further=further)
        self.assertIn(says, str(stopped.exception))

    def test_an_exact_rule_becomes_one_authority_with_no_human_sign_in(self):
        made = authorities([GITHUB], ORG, PROJECT)
        self.assertEqual(made, [{"org_id": ORG, "name": "github", "issuer": GITHUB["issuer"], "jwks_url": GITHUB["jwks_url"], "human": None,
                                 "workloads": [{"project": PROJECT, "policy": POLICY, "claims": GITHUB["trust"][0]}]}])

    def test_another_project_has_rules_of_its_own(self):
        further = {"40000000-0000-4000-8000-000000000000": "payroll", "50000000-0000-4000-8000-000000000000": "finance"}
        pay, fin = further
        theirs = copy.deepcopy(GITHUB["trust"])
        theirs[0].update(repository="acme/payroll", repository_id="43", workflow_ref="acme/payroll/.github/workflows/sign.yml@refs/heads/main")
        entry = {"project": pay, "policy": "60000000-0000-4000-8000-000000000000", "trust": theirs}
        made = authorities([{**GITHUB, "projects": [entry]}], ORG, PROJECT, further=further)
        # Everything that was there before stays with the first project.
        self.assertEqual(made[0]["workloads"], [*authorities([GITHUB], ORG, PROJECT)[0]["workloads"], {"project": pay, "policy": entry["policy"], "claims": theirs[0]}])
        said = to_protect(made, further)
        self.assertIn("acme/payroll, refs/heads/main, to payroll", said)
        self.assertNotIn("acme/scripts, refs/heads/main, to", said)
        # A build system that only sends to other projects.
        only = {name: value for name, value in GITHUB.items() if name not in ("policy", "trust")} | {"projects": [entry]}
        self.assertEqual([one["project"] for one in authorities([only], ORG, PROJECT, further=further)[0]["workloads"]], [pay])
        loose = copy.deepcopy(entry)
        del loose["trust"][0]["ref_protected"]
        self.assertEqual(len(not_asked([{**GITHUB, "projects": [loose]}])), 1)
        for wrong, says in (({**entry, "project": PROJECT}, "is the first project"), ({**entry, "project": ORG}, "nobody can upload to project " + ORG), ({**entry, "policy": "payroll-auto"}, "github, payroll: policy must be the ID of that project's"),
                            ({**entry, "trust": []}, "github, payroll: \"trust\" must list"), ({"project": pay, "trust": theirs}, "needs a project, a policy"), ("payroll", "needs a project, a policy"), (loose, "ref_protected"),
                            # One pipeline for two projects. The files of one team would go wherever the build says.
                            ({**entry, "trust": GITHUB["trust"]}, "the same as one of the first project")):
            self.refused(says, lambda s: s[0].update(projects=[wrong]), further=further)
        self.refused("the same as one of payroll", lambda s: s[0].update(projects=[entry, {**entry, "project": fin}]), further=further)
        self.refused("must be a list", lambda s: s[0].update(projects=[]), further=further)
        self.refused("has only the first project", lambda s: s[0].update(projects=[entry]))

    def test_a_github_rule_must_name_one_pipeline_exactly(self):
        for claim in GITHUB["trust"][0]:
            self.refused(claim, lambda s: s[0]["trust"][0].pop(claim) and None)
        for claim, value in (("repository_id", "scripts"), ("ref", "main"), ("ref", "refs/pull/7/merge"), ("ref", "refs/heads/*"),
                             ("ref", "refs/heads/main\nextra"), ("repository", "onlyname"),
                             ("repository", "someone/else"), ("workflow_ref", "acme/scripts/.github/workflows/sign.yml"), ("repository_id", 42)):
            self.refused("github: ", lambda s: s[0]["trust"][0].update({claim: value}))
        # An enterprise's own address on GitHub is held to the same rules.
        for issuer in ("https://token.actions.githubusercontent.com/acme", "https://token.actions.acme.ghe.com"):
            self.refused("workflow_ref", lambda s: s[0].update(issuer=issuer) or s[0]["trust"][0].pop("workflow_ref") and None)

    def test_a_new_github_rule_asks_for_a_protected_branch(self):
        old = copy.deepcopy(GITHUB)
        del old["trust"][0]["ref_protected"]
        # A site's first pipeline, and another one on a site that has some already.
        self.assertEqual(had_before({}), [])
        listed = {"features": ["pipelines"], "pipelines_not_asked": not_asked([GITHUB])}
        for state in ({}, {"features": ["email"]}, listed):
            with self.assertRaises(SystemExit) as stopped:
                authorities([old], ORG, PROJECT, had_before(state))
            for part in ('"ref_protected": "true"', "acme/scripts, refs/heads/main", '"allow_unprotected_branch": "true"'):
                self.assertIn(part, str(stopped.exception))
        self.refused("use \"allow_unprotected_branch\"", lambda s: s[0]["trust"][0].update(ref_protected="false"))

        # A site from before 1.121 goes on as it was, and is told what to add. Its next new rule has to ask.
        upgraded = {"features": ["pipelines"]}
        self.assertIsNone(had_before(upgraded))
        made = authorities([old], ORG, PROJECT, had_before(upgraded))
        self.assertEqual(made[0]["workloads"][0]["claims"], old["trust"][0])
        said = to_protect(made)
        self.assertEqual(said.count("github: acme/scripts, refs/heads/main"), 2)
        self.assertIn('add "ref_protected": "true"', said)
        upgraded["pipelines_not_asked"] = not_asked([old])
        self.assertEqual(authorities([old], ORG, PROJECT, had_before(upgraded)), made)
        another = copy.deepcopy(old)
        another["trust"][0].update(ref="refs/heads/release")
        with self.assertRaises(SystemExit):
            authorities([another], ORG, PROJECT, had_before(upgraded))
        # Once it asks, it can't quietly stop asking.
        upgraded["pipelines_not_asked"] = not_asked([GITHUB])
        with self.assertRaises(SystemExit):
            authorities([old], ORG, PROJECT, had_before(upgraded))

        self.assertNotIn("nothing protects them", to_protect(authorities([GITHUB], ORG, PROJECT)))

    def test_an_unprotected_branch_on_github_has_to_be_allowed_by_name(self):
        small = copy.deepcopy(GITHUB)
        del small["trust"][0]["ref_protected"]
        small["trust"][0]["allow_unprotected_branch"] = "true"
        made = authorities([small], ORG, PROJECT)
        # It's for this tool. GitHub never says it, so a rule with it in would let nothing in.
        self.assertNotIn("allow_unprotected_branch", made[0]["workloads"][0]["claims"])
        self.assertNotIn("ref_protected", made[0]["workloads"][0]["claims"])
        self.assertIn("even if GitHub says that nothing protects them", to_protect(made))
        self.assertEqual(not_asked([small]), [])
        self.refused("not both", lambda s: s[0]["trust"][0].update(allow_unprotected_branch="true"))
        self.refused('must be "true"', lambda s: s[0]["trust"][0].update(allow_unprotected_branch="yes"))

    def test_other_mistakes_stop_before_anything_changes(self):
        self.refused("at least one build system", lambda s: s.clear())
        self.refused("must list at least one pipeline", lambda s: s[0].update(trust=[]))
        self.refused("at least one claim", lambda s: s[0].update(trust=[{}]))
        self.refused("ID of your automatic policy", lambda s: s[0].update(policy="scripts-auto"))
        self.refused("plain https", lambda s: s[0].update(issuer="http://token.actions.githubusercontent.com"))
        self.refused("can't be \"entra\"", lambda s: s[0].update(name="entra"))
        self.refused("doesn't know password", lambda s: s[0].update(password="x"))
        # The server only reads the first authority for an issuer, so a second would never work.
        self.refused("only be used once", lambda s: s.append({**GITHUB, "name": "github-2"}))

    def test_a_gitlab_com_rule_requires_protected_ref_and_safe_trigger(self):
        gitlab = {
            "name": "gitlab",
            "issuer": "https://gitlab.com",
            "jwks_url": "https://gitlab.com/oauth/discovery/keys",
            "policy": POLICY,
            "trust": [{
                "project_path": "acme/platform/scripts",
                "project_id": "9981",
                "ref": "main",
                "ref_type": "branch",
                "ref_protected": "true",
                "pipeline_source": "push",
            }],
        }
        made = authorities([gitlab], ORG, PROJECT)
        self.assertEqual(made[0]["name"], "gitlab")
        self.assertEqual(made[0]["workloads"][0]["claims"]["project_path"], "acme/platform/scripts")

        for claim in gitlab["trust"][0]:
            bad = [copy.deepcopy(gitlab)]
            bad[0]["trust"][0].pop(claim)
            with self.assertRaises(SystemExit) as stopped:
                authorities(bad, ORG, PROJECT)
            self.assertIn(claim, str(stopped.exception))

        for claim, value in (
            ("project_path", "onlyone"),
            ("project_id", "not-a-number"),
            ("ref", "main extra"),
            ("ref_type", "merge_request"),
            ("ref_protected", "false"),
            ("pipeline_source", "merge_request_event"),
            ("allow_unprotected_branch", "true"),
        ):
            bad = [copy.deepcopy(gitlab)]
            bad[0]["trust"][0][claim] = value
            with self.assertRaises(SystemExit) as stopped:
                authorities(bad, ORG, PROJECT)
            self.assertIn("gitlab: ", str(stopped.exception))

    def test_an_azure_devops_rule_names_exactly_one_pipeline(self):
        organisation = "0ca3ddd9-f0b0-4635-a98c-5866526961b6"
        azure = {
            "name": "azure-devops",
            "issuer": f"https://vstoken.dev.azure.com/{organisation}",
            "jwks_url": "https://vstoken.dev.azure.com/.well-known/jwks",
            "policy": POLICY,
            "trust": [{"org_id": organisation, "prj_id": "271ef6f7-5998-4b0f-86fb-4b54d9129990", "def_id": "12", "rpo_id": "5c1f0d5e-3f0b-4a57-9d0e-0f4c9c1f7a10", "rpo_ref": "refs/heads/main"}],
        }
        self.assertEqual(authorities([azure], ORG, PROJECT)[0]["workloads"][0]["claims"]["def_id"], "12")
        for claim in azure["trust"][0]:
            bad = copy.deepcopy(azure)
            bad["trust"][0].pop(claim)
            with self.assertRaises(SystemExit) as stopped:
                authorities([bad], ORG, PROJECT)
            self.assertIn(claim, str(stopped.exception))
        for claim, value in (("org_id", POLICY), ("prj_id", "Internal tools"), ("def_id", "Sign scripts"), ("rpo_ref", "main")):
            bad = copy.deepcopy(azure)
            bad["trust"][0][claim] = value
            with self.assertRaises(SystemExit):
                authorities([bad], ORG, PROJECT)
        # Nothing in an identity says whether the branch is protected, so the operator is told to look.
        said = to_protect(authorities([azure], ORG, PROJECT))
        for part in ("azure-devops: pipeline 12, refs/heads/main", "can't see which rules", "second person"):
            self.assertIn(part, said)
        self.assertEqual(to_protect([]), "")


if __name__ == "__main__":
    unittest.main()
