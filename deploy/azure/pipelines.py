"""Checks the build systems an operator wants Brigalow to trust. Used by deploy.py --pipelines."""
import re
import urllib.parse
import uuid

# Everyone on GitHub or GitLab gets identities from the same place, so a loose rule would trust strangers.
# The numeric ID matters as well as the path, because someone else can take a deleted repo/project's name.
GITHUB = ("repository", "repository_id", "ref", "workflow_ref")
GITLAB = ("project_path", "project_id", "ref", "ref_type", "ref_protected", "pipeline_source")


def github(issuer):
    return (urllib.parse.urlsplit(issuer).hostname or "").startswith("token.actions.")


def gitlab(issuer, claims):
    """Your own GitLab server as well as gitlab.com: everyone who can use it can get an identity from it."""
    host = (urllib.parse.urlsplit(issuer).hostname or "").lower()
    return host == "gitlab.com" or host.endswith(".gitlab.com") or host.startswith("gitlab.") or "project_path" in claims


def web(value):
    parts = urllib.parse.urlsplit(value if isinstance(value, str) else "")
    return parts.scheme == "https" and bool(parts.hostname) and not (parts.username or parts.password or parts.query or parts.fragment)


def rule(name, issuer, claims):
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


def authorities(systems, org, project):
    """Turns the operator's file into sign-in settings, or stops with what to fix."""
    if not isinstance(systems, list) or not systems:
        raise SystemExit("The pipelines file must be a list with at least one build system")
    made = []
    for system in systems:
        name = system.get("name", "") if isinstance(system, dict) else ""
        if not isinstance(name, str) or not re.fullmatch("[A-Za-z0-9_-]+", name) or name == "entra":
            raise SystemExit("Every build system needs a short name, made of letters, numbers, - and _. It can't be \"entra\"")
        if extra := set(system) - {"name", "issuer", "jwks_url", "policy", "trust"}:
            raise SystemExit(f"{name}: Brigalow doesn't know {', '.join(sorted(extra))}")
        if not web(system.get("issuer")) or not web(system.get("jwks_url")):
            raise SystemExit(f"{name}: issuer and jwks_url must be plain https addresses")
        if any(m["name"] == name or m["issuer"] == system["issuer"] for m in made):
            raise SystemExit(f"{name}: each name and issuer can only be used once. Put all its pipelines in one \"trust\" list")
        try:
            policy = str(uuid.UUID(system.get("policy")))
        except (TypeError, ValueError, AttributeError):
            raise SystemExit(f"{name}: policy must be the ID of your automatic policy") from None
        if not isinstance(system.get("trust"), list) or not system["trust"]:
            raise SystemExit(f"{name}: \"trust\" must list at least one pipeline")
        for claims in system["trust"]:
            rule(name, system["issuer"], claims)
        made.append({"org_id": org, "name": name, "issuer": system["issuer"], "jwks_url": system["jwks_url"], "human": None,
                     "workloads": [{"project": project, "policy": policy, "claims": claims} for claims in system["trust"]]})
    return made
