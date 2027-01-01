"""Checks the build systems an operator wants Brigalow to trust. Used by deploy.py --pipelines."""
import re
import urllib.parse
import uuid

# Everyone on GitHub or GitLab gets identities from the same place, so a loose rule would trust strangers.
# The numeric ID matters as well as the path, because someone else can take a deleted repo/project's name.
GITHUB = ("repository", "repository_id", "ref", "workflow_ref")
# Not something GitHub says. An operator writes it beside those to trust a branch that nothing protects, and it's never sent on.
UNPROTECTED = "allow_unprotected_branch"
AZURE_DEVOPS = ("org_id", "prj_id", "def_id", "rpo_id", "rpo_ref")
GITLAB = ("project_path", "project_id", "ref", "ref_type", "ref_protected", "pipeline_source")


def github(issuer):
    return (urllib.parse.urlsplit(issuer).hostname or "").startswith("token.actions.")


def azure_devops(issuer):
    return (urllib.parse.urlsplit(issuer).hostname or "").lower() == "vstoken.dev.azure.com"


def gitlab(issuer, claims):
    """Your own GitLab server as well as gitlab.com: everyone who can use it can get an identity from it."""
    host = (urllib.parse.urlsplit(issuer).hostname or "").lower()
    return host == "gitlab.com" or host.endswith(".gitlab.com") or host.startswith("gitlab.") or "project_path" in claims


def web(value):
    parts = urllib.parse.urlsplit(value if isinstance(value, str) else "")
    return parts.scheme == "https" and bool(parts.hostname) and not (parts.username or parts.password or parts.query or parts.fragment)


def guid(value):
    try:
        return str(uuid.UUID(value)) == value and uuid.UUID(value).int != 0
    except ValueError:
        return False


def one(claims):
    """Which pipeline a GitHub rule is for, so the same one is recognised the next time."""
    return " ".join(str(claims.get(c)) for c in ("repository_id", "ref", "workflow_ref"))


def parts(system):
    """What a build system can send to: the first project, and any others. Each has a policy and the pipelines it trusts."""
    first = [{"policy": system.get("policy"), "trust": system.get("trust")}] if {"policy", "trust"} & set(system) or not system.get("projects") else []
    return [*first, *system.get("projects", [])]


def not_asked(systems):
    """GitHub rules that don't say whether the branch has to be protected. Sites from before 1.121 can have them."""
    return [one(claims) for system in systems if github(system["issuer"]) for part in parts(system) for claims in part["trust"] if "ref_protected" not in claims and UNPROTECTED not in claims]


def had_before(state):
    """The rules a site already had that don't ask for protection, or None if it had pipelines before this tool kept a list."""
    if "pipelines_not_asked" in state:
        return state["pipelines_not_asked"]
    return None if "pipelines" in state.get("features", []) else []


def protection(name, claims, before):
    """A new rule only trusts a branch or tag that GitHub says is protected, unless somebody decides against that on purpose.
    One that the site already had goes on as it was, because its builds could stop otherwise."""
    if UNPROTECTED in claims:
        if claims[UNPROTECTED] != "true":
            raise SystemExit(f"{name}: {UNPROTECTED} must be \"true\". Leave it out if the branch is protected")
        if "ref_protected" in claims:
            raise SystemExit(f"{name}: use either ref_protected or {UNPROTECTED}, not both")
        return
    if claims.get("ref_protected", "true") != "true":
        raise SystemExit(f"{name}: ref_protected must be \"true\". To trust a branch that isn't protected, use \"{UNPROTECTED}\": \"true\" instead")
    if "ref_protected" not in claims and before is not None and one(claims) not in before:
        raise SystemExit(f"{name}: add \"ref_protected\": \"true\" for {claims['repository']}, {claims['ref']}. Then GitHub has to say that it's protected, or nothing gets in. "
                         f"If your organisation has decided to trust it without protection, add \"{UNPROTECTED}\": \"true\" instead")


def rule(name, issuer, claims, before=()):
    if not isinstance(claims, dict) or not claims or not all(isinstance(k, str) and k and isinstance(v, str) and v for k, v in claims.items()):
        raise SystemExit(f"{name}: each entry in \"trust\" needs at least one claim, and every value must be text in quotes")
    if any("*" in v or "<" in v for v in claims.values()):
        raise SystemExit(f"{name}: write each value in full. Brigalow matches it exactly, so * doesn't stand for anything")
    if github(issuer):
        if missing := [c for c in GITHUB if c not in claims]:
            raise SystemExit(f"{name}: add {', '.join(missing)}. Without {'it' if len(missing) == 1 else 'them'}, Brigalow could trust a pipeline you didn't mean")
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", claims["repository"]):
            raise SystemExit(f"{name}: repository must be owner/name")
        if not claims["repository_id"].isdigit():
            raise SystemExit(f"{name}: repository_id is a number. Find it with: gh api repos/{claims['repository']} --jq .id")
        if not re.fullmatch(r"refs/(heads|tags)/\S+", claims["ref"]):
            raise SystemExit(f"{name}: ref must start with refs/heads/ or refs/tags/")
        if not re.fullmatch(re.escape(claims["repository"]) + r"/\.github/workflows/[^/@]+\.ya?ml@refs/(heads|tags)/.+", claims["workflow_ref"]):
            raise SystemExit(f"{name}: workflow_ref must look like {claims['repository']}/.github/workflows/sign.yml@refs/heads/main")
        protection(name, claims, before)
        return
    if UNPROTECTED in claims:
        raise SystemExit(f"{name}: {UNPROTECTED} is only for GitHub")
    if azure_devops(issuer):
        if missing := [c for c in AZURE_DEVOPS if c not in claims]:
            raise SystemExit(f"{name}: add {', '.join(missing)}. Without {'it' if len(missing) == 1 else 'them'}, Brigalow could trust a pipeline you didn't mean")
        for claim in ("org_id", "prj_id"):
            if not guid(claims[claim]):
                raise SystemExit(f"{name}: {claim} is an ID such as 0171630d-0000-4000-8000-000000000000, in small letters")
        if issuer != f"https://vstoken.dev.azure.com/{claims['org_id']}":
            raise SystemExit(f"{name}: issuer must be https://vstoken.dev.azure.com/ followed by the same ID as org_id")
        if not claims["def_id"].isdigit():
            raise SystemExit(f"{name}: def_id is the pipeline's number. It's after definitionId= in the pipeline's address")
        if not re.fullmatch(r"refs/(heads|tags)/\S+", claims["rpo_ref"]):
            raise SystemExit(f"{name}: rpo_ref must start with refs/heads/ or refs/tags/")
        return
    if gitlab(issuer, claims):
        if missing := [c for c in GITLAB if c not in claims]:
            raise SystemExit(f"{name}: add {', '.join(missing)}. Without {'it' if len(missing) == 1 else 'them'}, Brigalow could trust a pipeline you didn't mean")
        if not re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+", claims["project_path"]):
            raise SystemExit(f"{name}: project_path must be group/project (or group/subgroup/project)")
        if not claims["project_id"].isdigit():
            raise SystemExit(f"{name}: project_id is a number. GitLab shows it on the project's page, under the three dots")
        if any(c.isspace() for c in claims["ref"]):
            raise SystemExit(f"{name}: ref is the name of one branch or tag, such as main")
        if claims["ref_type"] not in ("branch", "tag"):
            raise SystemExit(f"{name}: ref_type must be \"branch\" or \"tag\"")
        if claims["ref_protected"] != "true":
            raise SystemExit(f"{name}: ref_protected must be \"true\". Otherwise anyone who can push a branch with that name could sign")
        if claims["pipeline_source"] not in ("push", "web", "schedule", "api", "trigger", "parent_pipeline"):
            raise SystemExit(f"{name}: pipeline_source must be how the pipeline starts, such as \"push\". Merge requests can't be trusted, because anyone who can open one could sign")


def could_be_the_same(some, others):
    """Whether one pipeline could match both rules: nothing that both of them ask for is different."""
    both = (set(some) & set(others)) - {UNPROTECTED, "ref_protected"}
    return all(some[claim] == others[claim] for claim in both)


def authorities(systems, org, project, before=(), further=None):
    """Turns the operator's file into sign-in settings, or stops with what to fix. `before` is from had_before, and `further` has the
    projects that people can upload to besides the first one, with their names."""
    further = further or {}
    if not isinstance(systems, list) or not systems:
        raise SystemExit("The pipelines file must be a list with at least one build system")
    made = []
    for system in systems:
        name = system.get("name", "") if isinstance(system, dict) else ""
        if not isinstance(name, str) or not re.fullmatch("[A-Za-z0-9_-]+", name) or name == "entra":
            raise SystemExit("Every build system needs a short name, made of letters, numbers, - and _. It can't be \"entra\"")
        if extra := set(system) - {"name", "issuer", "jwks_url", "policy", "trust", "projects"}:
            raise SystemExit(f"{name}: Brigalow doesn't know {', '.join(sorted(extra))}")
        if not web(system.get("issuer")) or not web(system.get("jwks_url")):
            raise SystemExit(f"{name}: issuer and jwks_url must be plain https addresses")
        if any(m["name"] == name or m["issuer"] == system["issuer"] for m in made):
            raise SystemExit(f"{name}: each name and issuer can only be used once. Put all its pipelines in one \"trust\" list")
        if "projects" in system and (not isinstance(system["projects"], list) or not system["projects"]):
            raise SystemExit(f"{name}: \"projects\" must be a list with at least one project, or leave it out")
        workloads = []
        for part in parts(system):
            # An entry without a project is for the first one. That's what every rule was for before there could be others.
            inside = part in system.get("projects", [])
            called, target, whose = name, project, "your"
            if inside:
                if not isinstance(part, dict) or set(part) != {"project", "policy", "trust"}:
                    raise SystemExit(f"{name}: each entry in \"projects\" needs a project, a policy and \"trust\", and nothing else")
                target = str(part["project"]).strip().lower()
                if target == project:
                    raise SystemExit(f"{name}: {target} is the first project. Put its policy and \"trust\" beside the name, and not in \"projects\"")
                if target not in further:
                    raise SystemExit(f"{name}: nobody can upload to project {part['project']}. Add it to the --projects file first, or correct its ID" if further else f"{name}: this site has only the first project. Add the other one with --projects first")
                called, whose = f"{name}, {further[target]}", "that project's"
            try:
                policy = str(uuid.UUID(part["policy"]))
            except (TypeError, ValueError, AttributeError):
                raise SystemExit(f"{called}: policy must be the ID of {whose} automatic policy") from None
            if not isinstance(part["trust"], list) or not part["trust"]:
                raise SystemExit(f"{called}: \"trust\" must list at least one pipeline")
            for claims in part["trust"]:
                rule(called, system["issuer"], claims, before)
                for other in workloads:
                    if other["project"] != target and could_be_the_same(claims, other["claims"]):
                        raise SystemExit(f"{called}: a pipeline there could be the same as one of {further.get(other['project'], 'the first project')}. Each pipeline sends to one project, so take it out of one of them")
                workloads.append({"project": target, "policy": policy, "claims": {k: v for k, v in claims.items() if k != UNPROTECTED}})
        made.append({"org_id": org, "name": name, "issuer": system["issuer"], "jwks_url": system["jwks_url"], "human": None,
                     "workloads": workloads})
    return made


def to_protect(made, further=None):
    """What the operator has to check for themselves, because an identity says at most that there's some protection."""
    branches, loose = [], []
    for system in made:
        for work in system["workloads"]:
            claims = work["claims"]
            where = claims.get("repository") or claims.get("project_path") or (f"pipeline {claims['def_id']}" if "def_id" in claims else system["name"])
            line = f"  {system['name']}: {where}, {claims.get('ref') or claims.get('rpo_ref') or 'any branch'}"
            if work["project"] in (further or {}):
                line += f", to {further[work['project']]}"
            branches.append(line)
            if github(system["issuer"]) and "ref_protected" not in claims:
                loose.append(line)
    if not branches:
        return ""
    said = ["Builds that can send files without a password:", *branches,
            "Brigalow can't see which rules protect those branches, or who can get around them. Whoever can change one can send files as",
            "its build, so check that each needs a second person's approval. docs/guides/pipelines.md says where."]
    if loose:
        said += ["These are trusted even if GitHub says that nothing protects them:", *loose,
                 "For each one that's protected, add \"ref_protected\": \"true\" to its block in the pipelines file, and take out",
                 f"\"{UNPROTECTED}\" if it's there."]
    return "\n".join(said)
