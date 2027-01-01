#!/usr/bin/env python3
"""Sets up and changes Brigalow in Azure, one stage at a time. See docs/guides/azure-setup.md.

Every password goes straight into Key Vault. This makes them in memory and pipes them to Azure, so
none is printed, put on a command line or saved on this computer, and none can be read back.
"""
import argparse
import base64
import getpass
import ipaddress
import json
import os
import pathlib
import re
import secrets
import stat
import subprocess
import sys
import time
import urllib.parse
import uuid

import pipelines


def validate_work_dir(work: pathlib.Path) -> None:
    st = work.lstat()
    if not stat.S_ISDIR(st.st_mode) or (st.st_mode & 0o077) != 0:
        raise SystemExit("--work must be a private directory (0700)")


def sign_in_settings(text: str) -> dict:
    """Which app people sign in with, and which group has which role. A command that failed leaves an empty ID, and then nobody has that role."""
    settings, seen = json.loads(text), {}
    for name in ("client_id", "admins", "custodians", "submitters", "approvers"):
        value = str(settings.get(name) or "").strip()
        about = "the app registration's ID" if name == "client_id" else f"the ID of the brigalow-{name} group"
        try:
            value = str(uuid.UUID(value))
        except ValueError:
            raise SystemExit(f"Nothing was changed. In entra.json, {name} should be {about}, but it's {value!r}. Fix what went wrong in the step called Connect Microsoft Entra ID, then make entra.json again")
        if value in seen:
            raise SystemExit(f"Nothing was changed. In entra.json, {name} and {seen[value]} have the same ID. Each role needs a group of its own")
        seen[value] = name
        settings[name] = value
    return settings


PROJECT_ROLES = ("submitter", "approver", "auditor", "project_admin")


def team_groups(text: str, entra: dict) -> list[dict]:
    """Which group has which role in one project only. Brigalow would refuse to start with most of these mistakes, so this finds them first."""
    wrong = lambda n, why: SystemExit(f"Nothing was changed. In the --teams file, entry {n} {why}")
    try:
        entries = json.loads(text)
    except ValueError as problem:
        raise SystemExit(f"Nothing was changed. The --teams file isn't JSON: {problem}") from None
    if not isinstance(entries, list) or not entries:
        raise SystemExit("Nothing was changed. The --teams file has to be a list, with an entry for each group")
    everywhere = {entra[name]: name for name in ("admins", "custodians", "submitters", "approvers")}
    made = []
    for n, one in enumerate(entries, 1):
        if not isinstance(one, dict) or set(one) != {"group", "role", "project"}:
            raise wrong(n, "needs a group, a role and a project, and nothing else")
        entry = {"role": one["role"]}
        for name in ("group", "project"):
            try:
                entry[name] = str(uuid.UUID(str(one[name]).strip()))
            except ValueError:
                raise wrong(n, f"needs the {name}'s ID, and {one[name]!r} isn't one") from None
        if one["role"] not in PROJECT_ROLES:
            raise wrong(n, f"has the role {one['role']!r}. In one project, it can be {', '.join(PROJECT_ROLES)}")
        if entry["group"] in everywhere:
            raise wrong(n, f"has the same group as {everywhere[entry['group']]} in entra.json. That one gives the role for the whole organisation, so everybody in it would see every project. Use another group")
        if entry in made:
            raise wrong(n, "is there twice")
        made.append(entry)
    return made


def networks_allowed(ranges: list[str]) -> list[str]:
    """The networks that can reach the site. One wrong digit after the slash can let in a large part of the internet."""
    for one in ranges:
        try:
            whole = ipaddress.ip_network(one, strict=False)
        except ValueError:
            raise SystemExit(f"Nothing was changed. --allow {one} isn't a network range. Write one like 203.0.113.10/32 for one address, or 203.0.113.0/24 for 256")
        if "/" in one and one != str(whole):
            address = one.split("/")[0]
            # Nobody means to let in more than this by accident, so don't suggest it.
            all_of_them = f"For all of them, write {whole}" if whole.num_addresses <= 65536 else f"For the 256 around it, write {ipaddress.ip_network(address + '/24', strict=False)}"
            raise SystemExit(f"Nothing was changed. --allow {one} would let in {whole.num_addresses:,} addresses. {all_of_them}. For one address, write {address}/32")
    return ranges


def feed_secret(feed: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", feed.lower()).strip("-")
    if not slug or len("threat-feed-" + slug) > 127:
        raise SystemExit(f"Threat feed name {feed!r} cannot form a valid Key Vault secret name")
    return "threat-feed-" + slug


def parse_policies(spec: str) -> tuple[str, str]:
    parts = [s.strip() for s in spec.split(",")]
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise SystemExit("--policies must be two comma-separated names, e.g. scripts-auto,scripts-review")
    return parts[0], parts[1]


def own_policies(options, auto, policy="--{}-policy", takes="--{}"):
    """The policies that only macros or only programs use. Left out without them. Versions before 1.121 don't start with a setting they don't know.
    `policy` and `takes` are what to call them in a message."""
    lines = ""
    for kind, feature in (("macro", "macros"), ("program", "programs")):
        name = getattr(options, f"{kind}_policy", None)
        if name is None:
            continue
        if not re.fullmatch(r"[a-z0-9-]{1,64}", name):
            raise SystemExit(f"{policy.format(kind)} must be the name of one policy, e.g. {feature}-review")
        if name == auto:
            raise SystemExit(f"{policy.format(kind)} can't be {name}. That's the policy for scripts that nobody reads, and a person approves every one of these")
        if not getattr(options, feature):
            raise SystemExit(f"{policy.format(kind)} needs {takes.format(feature)} as well. Without it, nobody can upload one")
        lines += f"{kind}_policy = {json.dumps(name)}\n"
    return lines


def takes_uploads(org, project, auto, review, macros, programs, without_review, own):
    """One project that people can upload to, as the server's settings have it."""
    q = json.dumps
    return f"""
[[intake.bindings]]
org = {q(org)}
project = {q(project)}
auto_policy = {q(auto)}
review_policy = {q(review)}
macros = {str(macros).lower()}
programs = {str(programs).lower()}
without_review = {q(without_review)}
{own}"""


# The server connects to 100 keys at most when it starts, and a project has two while one is being replaced.
MOST_PROJECTS = 30


def further_projects(text, first):
    """The projects that people can upload to, besides the first one. Each entry has the names that config.toml has, and a short name of its own."""
    stop = lambda why: SystemExit(f"Nothing was changed. In the --projects file, {why}")
    try:
        entries = json.loads(text)
    except ValueError as problem:
        raise SystemExit(f"Nothing was changed. The --projects file isn't JSON: {problem}") from None
    if not isinstance(entries, list) or not entries:
        raise SystemExit("Nothing was changed. The --projects file has to be a list, with an entry for each project besides the first one. To take the last one out, leave --projects out, and add --turn-off projects this once")
    if len(entries) > MOST_PROJECTS:
        raise stop(f"there are {len(entries)} projects. {MOST_PROJECTS} is the most")
    needed = ("name", "project", "auto_policy", "review_policy", "without_review")
    made = []
    for n, one in enumerate(entries, 1):
        name = one.get("name") if isinstance(one, dict) else None
        if not isinstance(name, str) or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?", name):
            raise stop(f"entry {n} needs a short name of its own: 1 to 40 small letters, numbers and dashes, such as payroll")
        if missing := [field for field in needed if field not in one]:
            raise stop(f"{name} needs {' and '.join(missing)}")
        if unknown := set(one) - {*needed, "macros", "programs", "macro_policy", "program_policy"}:
            raise stop(f"{name} has {', '.join(sorted(unknown))}, which this doesn't know")
        try:
            project = str(uuid.UUID(one["project"].strip()))
        except (ValueError, AttributeError):
            raise stop(f"{name} needs the project's ID, and {one['project']!r} isn't one. The project's page on Brigalow shows it") from None
        if project == first:
            raise stop(f"{name} has the ID of the first project. That one is set up with --policies and the other options, so leave it out here")
        for other in made:
            if project == other["project"]:
                raise stop(f"{name} and {other['name']} have the same project")
            if name == other["name"]:
                raise stop(f"two projects are called {name}")
        auto, review = one["auto_policy"], one["review_policy"]
        for field in ("auto_policy", "review_policy"):
            if not isinstance(one[field], str) or not re.fullmatch(r"[a-z0-9-]{1,64}", one[field]):
                raise stop(f"{name} needs the name of one policy in {field}: small letters, numbers and dashes, such as {name}-{field.split('_')[0]}")
        if auto == review:
            raise stop(f"{name} has {auto} for both auto_policy and review_policy. One signs files that nobody reads, and the other needs a person, so they can't be the same")
        choices = {field: one.get(field, False) for field in ("macros", "programs")}
        if wrong := [field for field, value in choices.items() if not isinstance(value, bool)]:
            raise stop(f"{name} has to have true or false for {' and '.join(wrong)}, without quotes")
        if one["without_review"] not in WITHOUT_REVIEW:
            raise stop(f"{name} has {one['without_review']!r} for without_review. It can be {', '.join(WITHOUT_REVIEW)}")
        for field in ("macro_policy", "program_policy"):
            if field in one and not isinstance(one[field], str):
                raise stop(f"{name} needs the name of one policy in {field}, or leave it out")
        try:
            own = own_policies(argparse.Namespace(**choices, macro_policy=one.get("macro_policy"), program_policy=one.get("program_policy")), auto, "{}_policy", "{}")
        except SystemExit as wrong:
            raise stop(f"{name}: {wrong}") from None
        made.append({"name": name, "project": project, "auto": auto, "review": review, **choices, "without_review": one["without_review"], "own": own})
    return made


def key_names(state):
    """Every name that this site has used for a key in its vault."""
    first = {state.get("script_key_name", "script-signing"), state.get("file_key_name", "file-signing")}
    for one in (state, *state.get("projects", {}).values()):
        first |= {one.get("script_key_name"), (one.get("next_script_key") or {}).get("name"), *one.get("old_script_key_names", [])} - {None}
    return first


def connect_projects(state, wanted, gone, all_off=False):
    """Gives each project a key of its own, and keeps what it knows about one that's taken out, so that it has the same key if it comes back.
    An entry that somebody deletes by accident would quietly take a team's uploads away. This stops first."""
    known, here = dict(state.get("projects", {})), {one["project"] for one in wanted}
    on = state.get("projects_on", [])
    names = {known[project]["name"]: project for project in on}
    if unknown := [name for name in gone if name not in names]:
        raise SystemExit(f"Nothing was changed. --project-gone doesn't know {', '.join(unknown)}. " + (f"It can be: {', '.join(sorted(names))}" if names else "The last run had no projects besides the first one"))
    if both := [name for name in gone if names[name] in here]:
        raise SystemExit(f"Nothing was changed. {', '.join(both)} {'is' if len(both) == 1 else 'are'} in the --projects file, and --project-gone says to take {'it' if len(both) == 1 else 'them'} out. Do one or the other")
    lost = [project for project in on if project not in here and known[project]["name"] not in gone]
    if lost and not all_off:
        listed = "".join(f"\n  {known[project]['name']}: {project}" for project in lost)
        raise SystemExit(f"Nothing was changed. The last run had these in the --projects file, and this one would stop people uploading to them:{listed}\n"
                         f"Put them back. If you mean to take them out, let the files that wait there be decided first. Then add --project-gone {' --project-gone '.join(known[project]['name'] for project in lost)} this once.")
    for one in wanted:
        if one["project"] in known:
            known[one["project"]] = {**known[one["project"]], "name": one["name"]}
            continue
        # A project that was taken out keeps its key, such as one whose ID was wrong the first time. So the next one gets a number.
        key, used, n = "script-signing-" + one["name"], key_names({**state, "projects": known}), 2
        while key in used:
            key, n = f"script-signing-{one['name']}-{n}", n + 1
        known[one["project"]] = {"name": one["name"], "script_key": str(uuid.uuid4()), "script_key_name": key}
    return {**state, "projects": known} if known else state


def project_called(state, name):
    """Which of the further projects has this name. One that was taken out can have the same one, such as after its ID was corrected, so
    the ones that people upload to come first."""
    known, on = state.get("projects", {}), state.get("projects_on", [])
    for these in (on, known):
        found = [project for project in these if project in known and known[project]["name"] == name]
        if len(found) == 1:
            return found[0]
    names = sorted({known[project]["name"] for project in on or known if project in known})
    raise SystemExit(f"Nothing was changed. --for-project doesn't know {name}. " + (f"It can be: {', '.join(names)}. Leave it out for the first project" if names else "This site has only the first project, so leave it out"))


def about_projects(state, wanted):
    """What people can upload to, for whoever ran it to pass on."""
    if not wanted:
        return ""
    lines = [f"People can also upload to {len(wanted)} {'project' if len(wanted) == 1 else 'projects'} besides the first one:"]
    for one in wanted:
        mine = state["projects"][one["project"]]
        lines += [f"  {one['name']} ({one['project']})", f"    Policies: {one['auto']} and {one['review']}. Signed with no person reading them: {WITHOUT_REVIEW[one['without_review']]}",
                  f"    Key: {mine['script_key_name']}, with this ID for the Keys page: {mine['script_key']}"]
        if mine.get("next_script_key"):
            lines.append(f"    Its next key: {mine['next_script_key']['name']}, with this ID: {mine['next_script_key']['id']}")
    return "\n".join([*lines, "A new one can't sign anything yet. First a key custodian adds its key on Keys, for that project and with that ID, and gives it a certificate.",
                      "Then an administrator makes its policies with exactly those names. The Policies page says what's missing."])


def validate_server_name(server: str | None, live_host: str | None) -> str:
    if not server:
        raise SystemExit("--server is required: the name of the restored copy")
    if live_host and server == live_host.split(".")[0]:
        raise SystemExit("--server must name the restored copy, not the live database")
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", server):
        raise SystemExit("--server must be a valid Azure PostgreSQL server name")
    return server


def network_choice(options, environments, networks):
    """Whether the site is on the internet and which addresses its network uses, as the template wants them."""
    # By name, because the group can have others in it, such as one it's connected to.
    environments = [e for e in environments if e["name"] == "brigalow-env"]
    networks = [n for n in networks if n["name"] == "brigalow-net"]
    if networks:
        range_ = networks[0]["addressSpace"]["addressPrefixes"][0]
        if options.network and options.network != range_:
            raise SystemExit(f"This site's network is {range_}, and Azure can't change that. Nothing was changed. Leave out --network")
        if not environments:
            return {"internalOnly": options.internal, "networkRange": range_}
        internal = bool((environments[0]["properties"].get("vnetConfiguration") or {}).get("internal"))
        if options.internal and not internal:
            raise SystemExit("This site was made on the internet, and Azure can't change that. Nothing was changed. Make a new site in another resource group with --internal")
        return {"internalOnly": internal, "networkRange": range_}
    range_ = options.network or "10.60.0.0/16"
    try:
        asked = ipaddress.ip_network(range_)
    except ValueError:
        raise SystemExit("--network must be a range such as 10.60.0.0/16")
    if asked.version != 4 or not asked.is_private or asked.prefixlen != 16:
        raise SystemExit("--network must be a private /16, such as 10.61.0.0/16")
    return {"internalOnly": options.internal, "networkRange": range_}


# What the azure stage can add, by its option, and what a site would lose without it. Each starts off.
AZURE_FEATURES = {
    "private-registry": "the private registry that the website's image comes from",
    "private-monitor": "the private way to Azure Monitor",
    "firewall": "sending what goes out through your firewall",
    "zone-redundant-database": "the second copy of the database in another data centre",
}
# Turning these off leaves things in Azure that somebody has to delete, so finding them there doesn't mean they're on.
LEFT_BEHIND = ("private-registry", "private-monitor")
# These belong to the first database, which is the only one the template knows.
OF_THE_DATABASE = ("zone-redundant-database", "database-storage")
STORAGE_SIZES = (32, 64, 128, 256, 512, 1024, 2048, 4096)


def storage_size(value):
    if not value.isdecimal() or int(value) not in STORAGE_SIZES:
        raise argparse.ArgumentTypeError("has to be one of the sizes Azure sells: " + ", ".join(map(str, STORAGE_SIZES)))
    return int(value)


def azure_asked(options):
    """Which of those this run asks for, with what it says about each."""
    asked = {name: getattr(options, name.replace("-", "_"), None) for name in (*AZURE_FEATURES, "database-storage")}
    return {name: value for name, value in asked.items() if value}


def names_to_turn_off(options):
    return [name.strip().lstrip("-") for name in (options.turn_off or "").split(",") if name.strip()]


def azure_choices(state, options, found):
    """Each option stays as it was until somebody chooses again, because people run this stage for other reasons, such as a new
    password. `found` is what Azure has now, in case the private folder doesn't know about it. False means turned off on purpose."""
    known, now, meant = state.get("azure", {}), azure_asked(options), names_to_turn_off(options)
    if "database-storage" in meant:
        raise SystemExit("Nothing was changed. Azure can't make a database's storage smaller, so there's no way to turn that off")
    if unknown := [name for name in meant if name not in AZURE_FEATURES]:
        where = " The app stage has that one." if any(name in FEATURES for name in unknown) else ""
        raise SystemExit(f"Nothing was changed. In the azure stage, --turn-off doesn't know {', '.join(unknown)}.{where} Here it takes: {', '.join(AZURE_FEATURES)}")
    if both := [name for name in meant if name in now]:
        raise SystemExit(f"Nothing was changed. This both uses and turns off {', '.join(both)}. Take one of them out")
    # A route that's still there after somebody turned the firewall off is a run that didn't finish, so this one does.
    settled = lambda name: name in known if name in (*LEFT_BEHIND, "firewall") else known.get(name)
    surprises = [name for name in AZURE_FEATURES if name in found and not settled(name) and name not in now and name not in meant]
    if surprises:
        listed = "".join(f"\n  --{name}: {AZURE_FEATURES[name]}" for name in surprises)
        raise SystemExit(f"Nothing was changed. Azure has these, but state.json in your private folder doesn't have them as on, and this run could undo them:{listed}\n"
                         f"Add them to this command to keep them. If you mean to turn them off, add --turn-off {','.join(surprises)} this once.")
    return {**known, **now, **{name: False for name in meant}}


OUR_ROUTES = "brigalow-routes"


def routes_on_website(networks, group):
    """The route table on the website's subnet: whether it's the one this tool makes, and its ID if it's somebody else's."""
    for network in networks:
        for subnet in (network.get("subnets") or []) if network["name"] == "brigalow-net" else []:
            if subnet["name"] == "app" and (subnet.get("routeTable") or {}).get("id"):
                table = subnet["routeTable"]["id"]
                ours = table.lower().endswith(f"/resourcegroups/{group}/providers/microsoft.network/routetables/{OUR_ROUTES}".lower())
                return ours, None if ours else table
    return False, None


def other_routes(theirs, chosen, asked):
    """A subnet can have one route table. Somebody else's is never replaced, only left where it is."""
    if theirs and chosen.get("firewall"):
        name = theirs.rsplit("/", 1)[1]
        raise SystemExit(f"Nothing was changed. The website's subnet already has the route table {name}, which this tool didn't make, and a subnet can only have one. Ask your network team about it. "
                         + ("If it already sends traffic to the firewall, you don't need --firewall. " if asked else "If it's meant to take the place of --firewall, add --turn-off firewall this once, and theirs stays. ")
                         + "Otherwise, have them take it off first, then run this again")
    return {"otherRouteTable": theirs} if theirs else {}


def connected_to(networks):
    return {p["name"] for n in networks if n["name"] == "brigalow-net" for p in n.get("virtualNetworkPeerings") or [] if p.get("peeringState") == "Connected"}


def connections_to_expect(state, networks, gone):
    """The other networks that should still be connected afterwards. state.json has any that a run before this one lost."""
    before = set(state.get("lost_connections", []))
    if unknown := sorted(set(gone) - before):
        raise SystemExit(f"Nothing was changed. --connection-gone doesn't know {', '.join(unknown)}. " + (f"It can be: {', '.join(sorted(before))}" if before else "No connection is missing"))
    return (before - set(gone)) | connected_to(networks)


def firewall_reachable(address, range_, networks):
    """Once the route is there, everything the website sends goes to this address. If nothing answers, the site stops."""
    try:
        where = ipaddress.ip_address(address)
    except ValueError:
        raise SystemExit(f"Nothing was changed. --firewall {address} isn't an address. Write the firewall's private one, such as 10.0.1.4")
    if where.version != 4 or not where.is_private:
        raise SystemExit(f"Nothing was changed. --firewall {address} isn't a private address. Use the one the firewall has on your own network, such as 10.0.1.4")
    if where in ipaddress.ip_network(range_):
        raise SystemExit(f"Nothing was changed. --firewall {address} is inside Brigalow's own network, {range_}. The firewall has to be on another one, connected to it")
    ours = [n for n in networks if n["name"] == "brigalow-net"]
    joined = [p for n in ours for p in n.get("virtualNetworkPeerings") or [] if p.get("peeringState") == "Connected"]
    reached = [r for p in joined for r in (p.get("remoteAddressSpace") or {}).get("addressPrefixes") or []]
    if not any(where in ipaddress.ip_network(r, strict=False) for r in reached if ":" not in r):
        raise SystemExit(f"Nothing was changed. Brigalow's network isn't connected to one that has {address}, so nothing could get out and the site would stop. "
                         "Make the site without --firewall first. Then have your network team peer brigalow-net with the firewall's network and add the rules, and run this again")


GENERAL_PURPOSE = ("Standard_D2ds_v5", "GeneralPurpose")


def second_copy_flag(version, on):
    """Azure renamed this option in June 2026, and the old name doesn't work any more."""
    parts = re.match(r"(\d+)\.(\d+)", version or "")
    if parts and (int(parts[1]), int(parts[2])) < (2, 87):
        return "--high-availability " + ("ZoneRedundant" if on else "Disabled")
    return "--zonal-resiliency " + ("Enabled" if on else "Disabled")


def about_server(server):
    """What Azure says about a database: its size, tier, storage, and how its second copy is kept."""
    live = (server or {}).get("properties") or {}
    size = (server or {}).get("sku") or {}
    return size.get("name"), size.get("tier"), (live.get("storage") or {}).get("storageSizeGB") or 0, (live.get("highAvailability") or {}).get("mode") or "Disabled"


def own_settings(chosen, moved, server, where, flag):
    """What a restored database doesn't have yet, out of what was chosen for the first one. A restore never brings the second copy."""
    _, tier, storage, mode = about_server(server)
    update, needs = f"az postgres flexible-server update {where} -n {moved}", []
    if (chosen.get("database-storage") or 0) > storage:
        needs.append(f"{update} --storage-size {chosen['database-storage']}")
    if chosen.get("zone-redundant-database") and mode == "Disabled":
        if tier not in ("GeneralPurpose", "MemoryOptimized"):
            needs.append(f"{update} --tier {GENERAL_PURPOSE[1]} --sku-name {GENERAL_PURPOSE[0]}")
        needs.append(f"{update} {flag(True)}")
    if not needs:
        return ""
    return (f"Your choices for the first database don't apply to {moved}, which this site uses now. The template doesn't know that one, so give it its own. "
            "Changing the tier stops the site for a few minutes:\n" + "\n".join(needs))


def database_plan(options, chosen, server, moved, location, where, flag):
    """What the template needs for its own database, and anything to tell people. `server` is what Azure has there now, or None.
    `moved` is the restored one this site uses instead, if it does. `flag` gives the option that makes or removes a second copy."""
    now = azure_asked(options)
    size, tier, has, mode = about_server(server)
    command = lambda name: f"az postgres flexible-server update {where} -n {name}"
    if moved:
        if asked := [name for name in OF_THE_DATABASE if name in now]:
            raise SystemExit(f"Nothing was changed. This site uses the database {moved}, which was restored from a backup, and the template only knows the first one. Change {moved} yourself, and leave out {' and '.join('--' + name for name in asked)}:\n"
                             f"{command(moved)} --storage-size <GB>\n{command(moved)} --tier {GENERAL_PURPOSE[1]} --sku-name {GENERAL_PURPOSE[0]}\n{command(moved)} {flag(True)}")
        # Nobody uses the first one now, so this doesn't add to it, or make it again with more than it needs.
        values = {"databaseStorageGB": has} if has > 32 else {}
        if mode == "Disabled":
            return values, ""
        return ({**values, "databaseSize": size, "databaseTier": tier, **({"zoneRedundantDatabase": True} if mode == "ZoneRedundant" else {})},
                f"The first database, {server['name']}, still has its second copy, and you pay for both. This site doesn't use it. To remove only that copy:\n{command(server['name'])} {flag(False)}")
    wanted = chosen.get("database-storage") or 32
    if "database-storage" in now and wanted < has:
        raise SystemExit(f"Nothing was changed. The database has {has} GB, and Azure can't make it smaller. Choose {has} or more, or leave out --database-storage")
    values = {"databaseStorageGB": max(has, wanted)} if max(has, wanted) != 32 else {}
    if not chosen.get("zone-redundant-database"):
        if mode != "Disabled":
            raise SystemExit(f"Nothing was changed. The database still has its second copy, and has to lose it before it can go back to the small size. Run this, wait for it to finish, then try again:\n{command(server['name'])} {flag(False)}")
        return values, ""
    if location != "australiaeast":
        raise SystemExit("Nothing was changed. --zone-redundant-database needs Australia East. Australia Southeast doesn't have separate zones")
    if tier == "Burstable":
        raise SystemExit("Nothing was changed. The database is too small a size to have a second copy. Move it to a bigger one first. The site stops for a few minutes while that happens:\n"
                         f"{command(server['name'])} --tier {GENERAL_PURPOSE[1]} --sku-name {GENERAL_PURPOSE[0]}\nThen run this again straight away, because another run without the option puts the small size back")
    if mode == "SameZone":
        raise SystemExit(f"Nothing was changed. The database's second copy is in the same data centre, and Azure can't move it. Remove it, then run this again:\n{command(server['name'])} {flag(False)}")
    # Someone may have chosen a bigger one since.
    name, tier = (size, tier) if size and tier else GENERAL_PURPOSE
    return {**values, "zoneRedundantDatabase": True, "databaseSize": name, "databaseTier": tier}, ""


WORKSPACE = re.compile(r"/subscriptions/[0-9a-f-]{36}/resourceGroups/[^/?#\s]{1,90}/providers/Microsoft\.OperationalInsights/workspaces/[A-Za-z0-9-]{4,63}", re.I)


def workspace_id(value):
    if not WORKSPACE.fullmatch(value):
        raise SystemExit("Nothing was changed. --sentinel-workspace needs the workspace's whole ID. Its owner can get it with: az monitor log-analytics workspace show -g <group> -n <name> --query id -o tsv")
    return value


def workspace_fits(found, location):
    if not found or not found.get("location"):
        raise SystemExit("Nothing was changed. That workspace isn't there, or you can't read it. Check the ID, and ask its owner for the Log Analytics Contributor role on it")
    region = found["location"].replace(" ", "").lower()
    if region != location:
        raise SystemExit(f"Nothing was changed. That workspace is in {region}, and Brigalow is in {location}. They have to be in the same region")


COLUMNS = json.loads((pathlib.Path(__file__).resolve().parent / "sentinel-columns.json").read_text())


def make_table(az, workspace, pause=10, checks=30):
    """Brigalow's table in somebody else's workspace. Asking Azure for the table itself needs a role on that workspace and nothing
    more. A template would need one on its whole resource group. A table that's there already is left alone, so that
    how long its owners keep the entries stays as they set it."""
    url = f"https://management.azure.com{workspace}/tables/Brigalow_CL?api-version=2023-09-01"
    look = lambda: ((az("rest", "--method", "get", "--url", url, quiet=True) or {}).get("properties") or {})
    has = {c["name"] for c in (look().get("schema") or {}).get("columns") or []}
    if has >= {c["name"] for c in COLUMNS} - {"TimeGenerated"}:
        return
    try:
        # Put makes a new one. Patch keeps whatever this doesn't mention, such as how long entries are kept.
        az("rest", "--method", "patch" if has else "put", "--url", url, "--body", "@/dev/stdin", parse=False, stdin=json.dumps({"properties": {"schema": {"name": "Brigalow_CL", "columns": COLUMNS}}}))
    except SystemExit as error:
        raise SystemExit(f"The website wasn't changed. Azure didn't make Brigalow's table in that workspace. You need the Log Analytics Contributor role on the workspace itself. It said:\n{error}")
    for _ in range(checks):
        if look().get("provisioningState") == "Succeeded":
            return
        time.sleep(pause)
    raise SystemExit("The website wasn't changed. Azure is still making Brigalow's table in that workspace. Wait a few minutes, then run this again")


def render_threat_feed(org: str, feed: dict, secret_url: str | None = None, client_id: str | None = None) -> str:
    if not isinstance(feed, dict):
        raise SystemExit("Each threat feed entry must be a JSON object")
    entry = dict(feed)
    if "org" in entry:
        raise SystemExit("Threat feed JSON must not set org")
    if ("secret_url" in entry) != ("client_id" in entry):
        raise SystemExit("Threat feed JSON needs both secret_url and client_id, or neither")
    if secret_url is not None and client_id is not None:
        entry |= {"secret_url": secret_url, "client_id": client_id}
    lines = [f"\n[[threat_feeds]]\norg = {json.dumps(org)}\n"]
    for k, v in entry.items():
        if v is None:
            continue
        if not isinstance(k, str) or not re.fullmatch(r"[a-z][a-z0-9_]*", k):
            raise SystemExit(f"Invalid threat feed setting key: {k!r}")
        lines.append(f"{k} = {json.dumps(v)}\n")
    return "".join(lines)


# What our first test site called its vault. Keys remember the name they were made with, so a site keeps its own.
# The database's own tools, version 16. Jobs that use them get the database owner's password, so it's this exact image and
# not whatever its name leads to on the day. Docker Hub's name for it was postgres:16-alpine on 30 December 2026.
POSTGRES = "sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93"
FIRST_LABEL = "yumait-au-key-vault"
EVENTS = ("approval.requested", "approval.decided", "request.signed", "request.rejected", "request.failed", "request.expired")


def render_webhook(org: str, url: str, events: str, secret_url: str, client_id: str) -> str:
    """The same rules Brigalow has, so a mistake shows up here and not when the site restarts."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password or parts.query or parts.fragment:
        raise SystemExit("--webhook must be an https:// address with no password, question mark or # in it")
    wanted = [e.strip() for e in events.split(",") if e.strip()]
    if not wanted or any(e not in (*EVENTS, "all") for e in wanted):
        raise SystemExit("--webhook-events must be all, or some of: " + ", ".join(EVENTS))
    settings = {"org": org, "url": url, "secret_url": secret_url, "client_id": client_id, "events": wanted}
    return "\n[[notifications]]\n" + "".join(f"{k} = {json.dumps(v)}\n" for k, v in settings.items())


def webhook_key(typed: str) -> str:
    if len(typed) < 32 or not typed.isascii() or not typed.isprintable():
        raise SystemExit("The key needs at least 32 ordinary characters. Make one with: openssl rand -hex 32")
    return typed


def logo_text(path: pathlib.Path) -> str:
    """Azure stores settings as text, so a picture goes there in Base64. Brigalow turns it back."""
    picture = path.read_bytes()
    if len(picture) > 256 * 1024:
        raise SystemExit("--logo must be 256 KB or smaller")
    if not picture.startswith(b"\x89PNG\r\n\x1a\n") and b"<svg" not in picture[:4096].lower():
        raise SystemExit("--logo must be a PNG or SVG file")
    return base64.b64encode(picture).decode()


def certificate_name(pem: pathlib.Path) -> str:
    """What the root certificate calls itself, which is how Brigalow's pages name it."""
    shown = subprocess.run(["openssl", "x509", "-in", str(pem), "-noout", "-subject", "-nameopt", "multiline,utf8,-esc_msb"], check=True, capture_output=True, text=True).stdout
    names = dict(line.split("=", 1) for line in shown.splitlines() if "=" in line)
    names = {k.strip(): v.strip() for k, v in names.items()}
    return names.get("commonName") or names.get("organizationName") or "Your root certificate"


def start_new_key(state, name, used=()):
    """Adds a second script key next to the one in use, so signing never stops while the new one gets its certificate."""
    if not name or not re.fullmatch(r"[A-Za-z0-9-]{1,100}", name):
        raise SystemExit("--key-name is required: letters, numbers and dashes only, such as script-signing-2027-02")
    waiting = state.get("next_script_key")
    if waiting and waiting["name"] != name:
        raise SystemExit(f"{waiting['name']} is already being set up. Finish that one first, with --stage finish-key")
    # Azure won't make a second version of a key from here, and an old name could bring back an old certificate.
    if name in {state.get("script_key_name", "script-signing"), state.get("file_key_name", "file-signing"), *state.get("old_script_key_names", [])} or not waiting and name in used:
        raise SystemExit(f"{name} has been used before. A new key needs a new name")
    return {**state, "next_script_key": waiting or {"id": str(uuid.uuid4()), "name": name}}


def finish_new_key(state):
    """Makes the new script key the only one. The old one stays in the vault, but Brigalow can't use it any more."""
    if not state.get("next_script_key"):
        raise SystemExit("There's no new key to finish. Start with --stage new-key")
    rest = {k: v for k, v in state.items() if k != "next_script_key"}
    old = [*state.get("old_script_key_names", []), state.get("script_key_name", "script-signing")]
    return {**rest, "script_key": state["next_script_key"]["id"], "script_key_name": state["next_script_key"]["name"], "old_script_key_names": old}


WITHOUT_REVIEW = {"nothing": "nothing", "plain": "plain scripts that only read, calculate or print", "reports": "plain scripts, and reports that only read Windows details"}


def lock_after(value):
    if value == "off":
        return 0
    if not (value.isdecimal() and 1 <= int(value) <= 60):
        raise argparse.ArgumentTypeError("has to be from 1 to 60 minutes, or off")
    return int(value)


def choose_lock(state, asked):
    """None keeps what the site has."""
    if asked is None:
        return state
    return {k: v for k, v in state.items() if k != "lock_after"} | ({"lock_after": asked} if asked else {})


def session_rules(state):
    """Only for a site that has chosen them. Versions before 1.109 don't start with settings they don't know."""
    if not state.get("lock_after"):
        return ""
    # Azure's front door adds the address it heard from at the end. Whoever sent the request could have written the rest.
    return f'''
[session]
lock_after_minutes = {int(state["lock_after"])}

[client_address]
header = "x-forwarded-for"
proxies = 1
'''


def choose_second_person(state, asked):
    """None keeps what the site has. It starts off, because a team with one administrator or one key custodian would be stuck."""
    if asked is None:
        return state
    return {k: v for k, v in state.items() if k != "second_person"} | ({"second_person": True} if asked == "on" else {})


def second_person_rule(state):
    """Left out when it's off. Versions before 1.112 don't start with a setting they don't know."""
    return "\n[changes]\nsecond_person = true\n" if state.get("second_person") else ""


MARKINGS = {"unofficial": "UNOFFICIAL", "official": "OFFICIAL", "official-sensitive": "OFFICIAL: Sensitive", "protected": "PROTECTED"}


def choose_marking(state, asked):
    """None keeps what the site has. Nobody but the organisation can say what its information is, so it starts with nothing."""
    if asked is None:
        return state
    return {k: v for k, v in state.items() if k != "marking"} | ({"marking": asked} if asked != "off" else {})


def marking_rule(state):
    """Left out when there isn't one. Versions before 1.113 don't start with a setting they don't know."""
    return f'\n[information]\nmarking = "{state["marking"]}"\n' if state.get("marking") else ""


def sign_out(state, login):
    return {"logout_url": login + "/oauth2/v2.0/logout"} if state.get("lock_after") else {}


def choose_without_review(state, asked):
    """Remembers the choice. A run without the option must never start signing scripts that people were meant to read."""
    return {**state, "without_review": asked or state.get("without_review", "plain")}


# Everything the app stage turns on, by its option, and what people would lose without it.
FEATURES = {
    "allow": "the networks that can reach the site",
    "artifact-signing": "Azure Artifact Signing",
    "email-from": "emails",
    "logo": "your logo",
    "macro-policy": "the policy that only Office macros use, so new ones would need only what the usual review policy asks for",
    "macros": "Office files with macros",
    "pipelines": "build pipelines that sign in without a password",
    "policies": "the signing policies you chose",
    "projects": "uploads to every project besides the first one",
    "program-policy": "the policy that only programs and installers use, so new ones would need only what the usual review policy asks for",
    "programs": "programs and installers",
    "revocation-list": "checking whether your authority has revoked the signing certificate",
    "second-tsa": "your other timestamp services, so files would wait, and builds would fail, whenever the first one is away",
    "sentinel": "sending the audit log to Microsoft Sentinel",
    "sentinel-workspace": "using your security team's workspace for it, so new entries would go to Brigalow's own",
    "support": "your help desk's details",
    "teams": "the groups that give people a role in one project, so they'd lose it the next time they sign in",
    "threat-feeds": "threat lists",
    "tsa": "timestamps, so new signatures would stop working when the certificate expires",
    "webhook": "telling your other system when something happens",
    "windows-sandbox": "trying scripts on Windows",
    "gb-a-day": "a daily upload limit that isn't 5 GB",
}


def turned_on(options):
    """Which of those this run asks for."""
    asked = {name: getattr(options, name.replace("-", "_"), None) for name in FEATURES if name not in ("support", "second-tsa")}
    asked["support"] = any(getattr(options, f"support_{part}", None) for part in ("name", "email", "phone", "url"))
    asked["second-tsa"] = len(options.tsa or []) > 1
    return sorted(name for name, value in asked.items() if value)


def check_nothing_is_lost(state, options):
    """Every run starts from nothing, so an option someone forgot would quietly turn that feature off. This stops first."""
    meant = names_to_turn_off(options)
    if unknown := [name for name in meant if name not in FEATURES]:
        where = " The azure stage has that one." if any(name in AZURE_FEATURES for name in unknown) else ""
        raise SystemExit(f"--turn-off doesn't know {', '.join(unknown)}.{where} It takes: {', '.join(FEATURES)}")
    now = turned_on(options)
    if both := [name for name in meant if name in now]:
        raise SystemExit(f"This both uses and turns off {', '.join(both)}. Take one of them out")
    lost = [name for name in state.get("features", []) if name not in now and name not in meant]
    if lost:
        typed = {"support": "support-name and the others", "second-tsa": "tsa a second time"}
        listed = "".join(f"\n  --{typed.get(name, name)}: {FEATURES[name]}" for name in lost)
        raise SystemExit(f"Nothing has changed. The last run had these, and this one would turn them off:{listed}\n"
                         f"Put them back in the command. If you mean to turn them off, add --turn-off {','.join(lost)} this once.")
    return now


# The image can be an earlier version, when an upgrade didn't work out. Before 1.83, it can't mark the move in the audit log.
MOVED = ("brigalow-admin migrate; if brigalow-admin database-moved --help >/dev/null 2>&1; then brigalow-admin database-moved --org $ORG; "
         "else echo 'This version cannot mark the move in the audit log.'; fi")


def revocation_rule(addresses):
    """Where the authority's lists are. They're signed, so a plain http address is fine, and it's what most authorities use."""
    if len(addresses) > 8:
        raise SystemExit("--revocation-list can be used eight times at most")
    for address in addresses:
        parts = urllib.parse.urlsplit(address)
        if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.fragment:
            raise SystemExit(f"--revocation-list needs an address that starts with http:// or https://, and {address!r} isn't one. An ldap address doesn't work")
    return f"\n[revocation]\nlists = {json.dumps(addresses)}\n" if addresses else ""


def timestamp_services(folders):
    """The settings for the timestamp services, in the order they're asked, and their certificates. One looks the way it always
    has, because SOP 14 goes back to an earlier version with this tool, and that only knows how to read one."""
    if len(folders) > 4:
        raise SystemExit("--tsa can be used four times at most")
    settings, certificates, addresses = "", [], []
    for n, folder in enumerate(map(pathlib.Path, folders), 1):
        try:
            url = (folder / "url").read_text().strip()
            files = {part: (folder / f"{part}.pem").read_text() for part in ("signer", "root")}
        except (OSError, UnicodeDecodeError) as problem:
            raise SystemExit(f"Nothing has changed. --tsa {folder} needs three files: url, signer.pem and root.pem. {problem}") from None
        if url in addresses:
            raise SystemExit(f"Nothing has changed. Two --tsa folders have the address {url}. A second service only helps if it's somebody else's")
        addresses.append(url)
        name = "tsa" if n == 1 else f"tsa-{n}"
        certificates += [{"name": f"{name}-{part}", "value": text} for part, text in files.items()]
        settings += f"""
{"[tsa]" if len(folders) == 1 else "[[tsa]]"}
url = {json.dumps(url)}
signer_file = "/run/brigalow/{name}-signer.pem"
anchors = ["/run/brigalow/{name}-root.pem"]
"""
    return settings, certificates


def limits(options):
    """How much is checked at once and sent in a day. SOP 14 goes back to an earlier version with this tool, and a server that
    doesn't know a setting won't start. So one that came later is only written if someone chose it."""
    daily = f"\ngb_a_day = {options.gb_a_day}" if options.gb_a_day else ""
    return f"checks_at_once = {options.checks_at_once}{daily}"


def key_bindings(state, wanted=()):
    """The keys Brigalow can use: its ID for each, what it's for, its name in the vault, and its project."""
    def scripts(one, project):
        keys = [(one["script_key"], "intake", one.get("script_key_name", "script-signing"), project)]
        if one.get("next_script_key"):
            keys.append((one["next_script_key"]["id"], "intake", one["next_script_key"]["name"], project))
        return keys
    further = [key for one in wanted for key in scripts(state["projects"][one["project"]], one["project"])]
    return [*scripts(state, state["project"]), (state["file_key"], "test", state.get("file_key_name", "file-signing"), state["project"]), *further]


# Azure stops a job after 30 minutes (job.bicep), so this waits a little longer than that.
JOB_PAUSE, JOB_CHECKS = 5, 420
JOB_WORKING = ("Running", "Processing", "Unknown")


def any_running(runs):
    return any((run.get("properties") or {}).get("status") in JOB_WORKING for run in (runs or {}).get("value") or [])


def job_ending(ask, pause=JOB_PAUSE, checks=JOB_CHECKS):
    """How a job ended, or None if nobody can say yet. `ask` gives None when Azure doesn't answer."""
    try:
        for _ in range(checks):
            answer = ask()
            status = ((answer or {}).get("properties") or {}).get("status")
            if status and status not in JOB_WORKING:
                return status
            time.sleep(pause)
    except KeyboardInterrupt:
        pass
    return None


def job_query(run):
    assert re.fullmatch(r"[a-z0-9-]{1,80}", run), "Azure gave the job an odd name"
    return f'ContainerAppConsoleLogs | where ContainerGroupName startswith "{run}" | order by TimeGenerated asc | project Log | take 50'


def job_lines(answer):
    """What a job wrote, from a Log Analytics answer. Control characters could rewrite the screen, so they go."""
    tables = (answer or {}).get("tables") or [{}]
    rows = [str(row[0] or "") for row in tables[0].get("rows", [])]
    return [clean for row in rows if (clean := "".join(c for c in row if c.isprintable()).strip())]


def main():
    p = argparse.ArgumentParser()
    for name in ("subscription", "group", "work", "entra"):
        p.add_argument("--" + name, required=True)
    p.add_argument("--allow", action="append", default=[], help="CIDR allowed to reach the portal; repeatable")
    p.add_argument("--organisation", help="name shown on every page; needed once, for the database stage. The rename stage changes it")
    p.add_argument("--policies", help="automatic and review policy names; scripts-auto,scripts-review if you never set them")
    p.add_argument("--macro-policy", metavar="NAME", help="another review policy for Office files with macros, such as one that needs two people. They use the one in --policies without it. Needs --macros")
    p.add_argument("--program-policy", metavar="NAME", help="the same for programs and installers. Needs --programs")
    p.add_argument("--turn-off", metavar="OPTIONS", help="options you had last time and mean to leave out now, with commas between them. Without this, the app stage stops instead of turning something off")
    p.add_argument("--macros", action="store_true", help="let people upload Office files with macros; a person approves every one")
    p.add_argument("--without-review", choices=["nothing", "plain", "reports"], help="which scripts can be signed with no person reading them: nothing, plain ones that only read or calculate, or also reports that use commands such as Get-Service. It stays as it was until you choose again. A new site starts with plain")
    p.add_argument("--lock-after", type=lock_after, metavar="1-60|off", help="lock a session that nobody has used for this many minutes. The ISM asks for 15 at most. It also signs people out of Entra ID when they sign out of Brigalow, and writes the network address of each request in the audit log. It stays as it was until you choose again. A new site starts with 15; one from before version 1.109 has none of this until you choose. off turns all of it off again, which you need before you go back to an older version")
    p.add_argument("--second-person", choices=["on", "off"], help="a new signing policy waits until a second administrator confirms it, and whoever loads a key's certificate can't activate that key. It needs two administrators and two key custodians. It stays as it was until you choose again, and a new site starts with it off")
    p.add_argument("--marking", choices=[*MARKINGS, "off"], help="the protective marking to show on every signed-in page and in every spreadsheet. Your organisation decides which. It doesn't change what Brigalow allows, and doesn't mean it's approved for that level. It stays as it was until you choose again, and a new site starts without one")
    p.add_argument("--programs", action="store_true", help="let people upload .exe, .dll and .msi files; a person approves every one")
    p.add_argument("--windows-sandbox", action="store_true", help="also try scripts on Windows, when they use commands the Linux sandbox doesn't have. Build its image first. Scripts that only read Windows details can then be signed with no person reading them, unless --without-review is nothing")
    p.add_argument("--checks-at-once", type=int, choices=range(1, 21), default=6, metavar="1-20", help="how many files to check at once. Azure allows about 300 checks an hour unless Microsoft raises your limit, and 6 is enough to reach that")
    p.add_argument("--gb-a-day", type=int, choices=range(1, 1001), metavar="1-1000", help="how many GB one person or build can send in 24 hours; 5 unless you choose. Make sure the database has room before you raise it: the template gives it 32 GB")
    p.add_argument("--revocation-list", action="append", default=[], help="http or https address of your certificate authority's list of revoked certificates; repeatable. Nothing is signed with a certificate that's on it, and files wait if there's no current list")
    p.add_argument("--tsa", action="append", default=[], help="folder with url, signer.pem and root.pem for an HTTPS RFC 3161 service. Repeatable, up to four: the next one is asked when the one before it doesn't answer. Choose another provider for it. See docs/guides/timestamps.md")
    p.add_argument("--artifact-signing", help="JSON: url, root (PEM file) and profiles [{id, purpose, account, profile}]")
    p.add_argument("--sentinel", action="store_true", help="send the audit log to a Log Analytics table that Microsoft Sentinel can use")
    p.add_argument("--sentinel-workspace", metavar="ID", help="with --sentinel: put that table in another Log Analytics workspace, such as your security team's. It can be in another resource group or subscription, and has to be in the same region and Entra ID tenant. You need the Log Analytics Contributor role on it each time the app stage runs. We haven't tried this in Azure yet")
    for name in ("name", "email", "phone", "url"):
        p.add_argument("--support-" + name, help="shown on every page as the place to get help")
    p.add_argument("--logo", help="your organisation's logo, shown on every page: a PNG or SVG file, 256 KB or smaller")
    p.add_argument("--webhook", help="https:// address of another system to tell when something happens; store its key first, with --stage webhook-key. See docs/guides/webhooks.md")
    p.add_argument("--webhook-events", default="all", help="which events it gets, with commas between them")
    p.add_argument("--email-from", help="mailbox Brigalow's managed identity may send from; see docs/guides/email.md")
    p.add_argument("--email-tenant", help="tenant ID the mailbox is in, if it isn't this one; needs --email-app too")
    p.add_argument("--email-app", help="client ID of the app that tenant approved; see docs/guides/email.md")
    p.add_argument("--time-zone", default="Australia/Sydney", help="time zone for the times in emails")
    p.add_argument("--threat-feeds", help="JSON list of TAXII 2.1 collections; see docs/guides/threat-lists.md")
    p.add_argument("--pipelines", help="JSON list of build systems that can upload with a short-lived identity; see docs/guides/pipelines.md")
    p.add_argument("--projects", metavar="FILE", help="JSON list of projects that people can upload to besides the first one, each with its own key and policies. See the Azure Deployment Guide, section 12. We haven't tried this in Azure yet")
    p.add_argument("--project-gone", action="append", default=[], metavar="NAME", help="a project that was in the --projects file last time and that you've taken out on purpose; repeatable")
    p.add_argument("--for-project", metavar="NAME", help="for the new-key and finish-key stages: the project in the --projects file whose key you're replacing. Without it, it's the first project's")
    p.add_argument("--teams", metavar="FILE", help="JSON list of groups that have a role in one project only: group, role and project. See the Administrator Guide, guide 15. Turn it off before you go back to a version before 1.122, which won't start with it. We haven't tried this in Azure yet")
    p.add_argument("--key-name", help="name for the new script key, for the new-key stage, such as script-signing-2027-02")
    p.add_argument("--server", help="name of a restored database server, for the check-restore and use-restored stages")
    p.add_argument("--feed", help="name of the threat feed, for the feed-password stage")
    p.add_argument("--internal", action="store_true", help="for a new site, in the azure stage: keep it off the internet, so only your own network can reach it. It can't be changed later")
    p.add_argument("--network", metavar="RANGE", help="for a new site, in the azure stage: a private /16 for Brigalow's own network, if 10.60.0.0/16 is already used on a network it will be connected to")
    kept = "For the azure stage. It stays on until you use --turn-off. We haven't tried this in Azure yet"
    p.add_argument("--private-registry", action="store_true", help="fetch the website's image from a second registry that's closed to the internet. Images are still built in the first one, and sandboxes still come from there. " + kept)
    p.add_argument("--private-monitor", action="store_true", help="send the audit log to Azure Monitor through a private address, and refuse logs from outside. " + kept)
    p.add_argument("--firewall", metavar="ADDRESS", help="send everything the website sends out through a firewall with this private address. Connect the networks and add the firewall's rules first. " + kept)
    p.add_argument("--zone-redundant-database", action="store_true", help="keep a second copy of the database in another data centre. It needs a bigger database, and Australia East. Brigalow itself still runs as one copy. " + kept)
    p.add_argument("--database-storage", type=storage_size, metavar="GB", help="for the azure stage: the database's storage, 32 GB unless you choose. Azure can't make it smaller again. We haven't tried this in Azure yet")
    p.add_argument("--connection-gone", action="append", default=[], metavar="NAME", help="for the azure stage: a connection to another network that it says is missing was taken away on purpose, so stop asking about it; repeatable")
    p.add_argument("--stage", choices=["azure", "prepare", "database", "migrate", "passwords", "feed-password", "webhook-key", "check-restore", "use-restored", "rename", "new-key", "finish-key", "app"], required=True)
    a = p.parse_args()
    if a.stage != "azure" and (wrong := azure_asked(a)):
        raise SystemExit(f"Nothing was changed. {', '.join('--' + name for name in wrong)} only works with --stage azure")
    if a.stage != "app" and a.project_gone:
        raise SystemExit("Nothing was changed. --project-gone only works with --stage app")
    if a.stage not in ("new-key", "finish-key") and a.for_project:
        raise SystemExit("Nothing was changed. --for-project only works with --stage new-key and --stage finish-key")
    if a.stage != "azure" and a.connection_gone:
        raise SystemExit("Nothing was changed. --connection-gone only works with --stage azure")
    if a.sentinel_workspace:
        workspace_id(a.sentinel_workspace)
        if not a.sentinel:
            raise SystemExit("Nothing was changed. --sentinel-workspace needs --sentinel too")
    here, work = pathlib.Path(__file__).resolve().parent, pathlib.Path(a.work)
    validate_work_dir(work)
    os.umask(0o077)


    def az(*args, parse=True, quiet=False, stdin=None):
        r = subprocess.run(["az", *args, "--subscription", a.subscription, "--only-show-errors", "-o", "json"], capture_output=True, text=True, input=stdin)
        if r.returncode:
            if quiet:
                return None
            raise SystemExit(f"az {' '.join(args[:3])} failed: {r.stderr.strip()[:600]}")
        return json.loads(r.stdout) if parse and r.stdout.strip() else None


    def deploy(template, values, name):
        # Through a pipe, so passwords never touch the disk.
        parameters = json.dumps({"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#", "contentVersion": "1.0.0.0",
                                 "parameters": {k: {"value": v} for k, v in values.items()}})
        for wait in (30, 60, 120, 0):
            try:
                return az("deployment", "group", "create", "-g", a.group, "-n", name, "-f", str(here / template), "-p", "@/dev/stdin", "--query", "properties.outputs", stdin=parameters)
            except SystemExit as error:
                # A new permission can take a few minutes to work.
                if "unable to fetch secret" not in str(error) or not wait:
                    raise
                print(f"Waiting {wait} seconds for Azure to let {name} read its passwords", flush=True)
                time.sleep(wait)


    def set_owner_password(server, password):
        # Through a pipe, because anyone on this computer can read a command's options while it runs.
        az("rest", "--method", "patch", "--body", "@/dev/stdin", "--url",
           f"https://management.azure.com/subscriptions/{a.subscription}/resourceGroups/{a.group}/providers/Microsoft.DBforPostgreSQL/flexibleServers/{server}?api-version=2024-08-01",
           stdin=json.dumps({"properties": {"administratorLoginPassword": password}}))
        wait_until_ready(server)


    def wait_until_ready(server):
        missing = 0
        for _ in range(60):
            found = az("postgres", "flexible-server", "show", "-g", a.group, "-n", server, quiet=True)
            if found and found.get("state") == "Ready":
                return
            missing = 0 if found else missing + 1
            if missing == 3:
                raise SystemExit(f"There's no database server called {server} in {a.group}, or Azure isn't answering. Nothing was moved.")
            time.sleep(10)
        raise SystemExit(f"{server} isn't ready. Check its name, and that its restore has finished. Nothing was moved.")


    def about_database(name):
        return az("rest", "--method", "get", "--url", f"https://management.azure.com/subscriptions/{a.subscription}/resourceGroups/{a.group}/providers/Microsoft.DBforPostgreSQL/flexibleServers/{name}?api-version=2024-08-01")


    in_group = f"--subscription {a.subscription} -g {a.group}"
    flag = lambda on: second_copy_flag((az("version", quiet=True) or {}).get("azure-cli"), on)
    location = az("group", "show", "-n", a.group)["location"]
    assert location in ("australiaeast", "australiasoutheast"), "Australian regions only"
    if a.stage == "azure":
        # Brigalow starts containers itself, so no template mentions them, and Azure doesn't turn them on for a new
        # subscription. Without this, everything installs and then every check fails.
        try:
            az("provider", "register", "-n", "Microsoft.ContainerInstance", "--wait")
        except SystemExit:
            print(f"Couldn't check that this subscription can run containers. If it's new, someone who owns it has to run: az provider register --subscription {a.subscription} -n Microsoft.ContainerInstance --wait", flush=True)
        # A vault's recovery period can't be changed once it's made, so keep whatever it has.
        vaults = az("keyvault", "list", "-g", a.group, "--query", "[].properties.softDeleteRetentionInDays")
        networks = az("network", "vnet", "list", "-g", a.group) or []
        # Neither of these can be changed once they're made, so a site keeps what it has.
        where = network_choice(a, az("containerapp", "env", "list", "-g", a.group) or [], networks)
        state_file = work / "state.json"
        state = json.loads(state_file.read_text()) if state_file.exists() else {}
        there = {(r["type"].lower(), r["name"]) for r in az("resource", "list", "-g", a.group, "--query", "[].{type:type,name:name}") or []}
        # Every name ends the same way, so the vault's says which database is the template's and which was restored.
        ending = next((found[1] for _, name in sorted(there) if (found := re.fullmatch(r"brigalow-kv-([a-z0-9]{6})", name))), None)
        server = about_database(f"brigalow-pg-{ending}") if ("microsoft.dbforpostgresql/flexibleservers", f"brigalow-pg-{ending}") in there else None
        # The template only knows the first server. Brigalow may have moved to a restored one.
        moved = state.get("database_server")
        our_routes, their_routes = routes_on_website(networks, a.group)
        found = {name for name, here_now in {
            "private-registry": ("microsoft.containerregistry/registries", f"brigalow{ending}private") in there,
            "private-monitor": ("microsoft.insights/privatelinkscopes", "brigalow-monitor") in there,
            "firewall": our_routes,
            "zone-redundant-database": not moved and about_server(server)[3] != "Disabled",
        }.items() if here_now}
        chosen = azure_choices(state, a, found)
        more = other_routes(their_routes, chosen, bool(a.firewall))
        if a.firewall:
            firewall_reachable(a.firewall, where["networkRange"], networks)
        expected = connections_to_expect(state, networks, a.connection_gone)
        for_database, to_say = database_plan(a, chosen, server, moved, location, in_group, flag)
        more |= for_database
        more |= {"privateRegistry": True} if chosen.get("private-registry") else {}
        # False is a site that had it and turned it off.
        more |= {} if chosen.get("private-monitor") is None else {"privateMonitor": True} if chosen["private-monitor"] else {"reopenMonitor": True}
        more |= {"firewallAddress": chosen["firewall"]} if chosen.get("firewall") else {}
        if moved:
            in_use = about_database(moved)
            also = ""
            if "zone-redundant-database" in names_to_turn_off(a) and about_server(in_use)[3] != "Disabled":
                also = f"{moved}, the database this site uses, has a second copy of its own. This didn't change it. To remove that copy:\naz postgres flexible-server update {in_group} -n {moved} {flag(False)}"
            to_say = "\n".join(filter(None, [to_say, also, own_settings(chosen, moved, in_use, in_group, flag)]))
        def remember(**changes):
            """Writes state.json only if something's different. Nothing at all takes a name out."""
            nonlocal state
            new = {name: value for name, value in {**state, **changes}.items() if value or name not in changes}
            if new != state:
                state = new
                state_file.write_text(json.dumps(state))

        # Saved first, so that running this again after a problem carries on with the same choices, and knows what was connected.
        remember(azure=chosen, lost_connections=sorted(expected))
        # The database owner gets a new password every time, set on the server and in the vault together.
        owner = secrets.token_hex(24)
        if moved:
            print(f"This site uses the database {moved}. If this stops before it says created, run it again, or run --stage use-restored --server {moved}. Set-up jobs can't sign in to the database until one of them works.", flush=True)
        finished = False
        try:
            deploy("main.bicep", {"location": location, "databaseOwnerPassword": owner, **where, **({"vaultRecoveryDays": vaults[0]} if vaults else {}), **more}, "brigalow")
            if moved:
                set_owner_password(moved, owner)
            finished = True
        finally:
            if not finished:
                print("This didn't finish. Azure may have done part of it, so the database owner's password in Key Vault may not be the one the database has. The website doesn't use that password. Upgrades and other set-up jobs do, and can't sign in until this stage says created. "
                      "Fix what's wrong, then run it again.", flush=True)
            if expected:
                # Microsoft says a template can reset what it leaves out, and this one can't know about other people's networks.
                now_there = az("network", "vnet", "list", "-g", a.group, quiet=True)
                lost = expected if now_there is None else expected - connected_to(now_there)
                if lost and now_there is None:
                    print(f"Azure didn't say whether this site is still connected to other networks. Look at the peerings of brigalow-net. There should be: {', '.join(sorted(lost))}.", flush=True)
                elif lost:
                    print(f"This site has lost its connection to another network: {', '.join(sorted(lost))}. Ask your network team to make it again now. Until then, people on that network can't reach the site, and nothing gets to a firewall there. "
                          f"If it was taken away on purpose, add --connection-gone {' --connection-gone '.join(sorted(lost))} next time.", flush=True)
                # After a run that stopped, Azure may still be at work, so what was there stays written down until a later one.
                if finished:
                    remember(lost_connections=sorted(lost))
        if their_routes:
            print(f"Somebody else's route table, {their_routes.rsplit('/', 1)[1]}, is on the website's subnet. It was left there.")
        if to_say:
            print(to_say)
        on = {name: value for name, value in chosen.items() if value and not (moved and name in OF_THE_DATABASE)}
        if on:
            print("Optional parts that are on:", ", ".join(f"{name} ({value})" if value is not True else name for name, value in on.items()))
        if any(name in azure_asked(a) or name in names_to_turn_off(a) for name in LEFT_BEHIND):
            print("Run the app stage now, or for a new site when you get to it. That's when the website starts or stops using the private registry and the private way to Azure Monitor.")
        if left := [name for name in names_to_turn_off(a) if name in LEFT_BEHIND]:
            print(f"Azure keeps what was made for {' and '.join(left)}, and charges for it, until you delete it. Run the app stage first. The Azure Deployment Guide, section 11, has the commands.")
        print("created")
        sys.exit()
    out = {k: v["value"] for k, v in az("deployment", "group", "show", "-g", a.group, "-n", "brigalow", "--query", "properties.outputs").items()}
    sandbox_group = a.group + "-sandbox"
    state_file = work / "state.json"
    stored = json.loads(state_file.read_text()) if state_file.exists() else {}
    # The azure stage can come first, and only writes down its own choices.
    if a.stage != "prepare" and "org" not in stored:
        raise SystemExit(f"{state_file} {'is only partly filled in' if stored else 'is missing'}. It says which organisation and keys this site has, so nothing was changed. Copy the private folder back from wherever your team keeps it. If this is a new installation, run --stage prepare first.")
    state = stored if "org" in stored else {k: str(uuid.uuid4()) for k in ("org", "project", "script_key", "file_key")} | {"vault_label": "azure-key-vault", "lock_after": 15} | stored
    website, setup = out["identityPrincipalId"], out["setupPrincipalId"]
    first_host = out["databaseHost"]
    if state.get("database_server"):
        out["databaseHost"] = state["database_server"] + ".postgres.database.azure.com"


    def in_vault(kind, name):
        """What Azure says about a key or secret. It never includes a secret's value."""
        return az("resource", "show", "-g", a.group, "--namespace", "Microsoft.KeyVault", "--parent", "vaults/" + out["vaultName"], "--resource-type", kind, "-n", name,
                  "--query", "properties", quiet=True)


    if "org" not in stored:
        if in_vault("keys", "script-signing"):
            raise SystemExit(f"This site already has signing keys, but {state_file} {'is only partly filled in' if stored else 'is missing'}, so nothing was changed. Copy the private folder back from wherever your team keeps it.")
        state_file.write_text(json.dumps(state))


    def wait_until_serving():
        """Azure keeps the last version running until the new one answers. If the new one can't start, nobody would notice."""
        newest = None
        for _ in range(60):
            now = az("containerapp", "show", "-g", a.group, "-n", "brigalow", "--query", "properties.{newest:latestRevisionName,ready:latestReadyRevisionName}", quiet=True) or {}
            newest = now.get("newest") or newest
            if newest and now.get("ready") == newest:
                return
            time.sleep(5)
        raise SystemExit(f"The new version, {newest or 'brigalow'}, hasn't started after five minutes. If there was an earlier version, it's still running for now, with its old settings. If this upgrade changed the database, that version can't start again once it stops, so don't leave it like this. To see why, run:\n"
                         f"az containerapp logs show --subscription {a.subscription} -g {a.group} -n brigalow --revision {newest or '<revision>'} --tail 50\nThen fix the option it names, and run this again.")


    def store(name, value, about, *readers):
        deploy("secret.bicep", {"vaultName": out["vaultName"], "secretName": name, "value": value, "about": about, "readers": list(readers)}, "brigalow-" + name)
        print(f"{name}: stored in Key Vault", flush=True)


    def new_app_password():
        store("db-app-password", secrets.token_hex(24), "Brigalow website database login", website, setup)


    def new_registry_password():
        # This login can only fetch the sandbox image. Sandboxes have no identity of their own to use instead.
        if not az("acr", "token", "show", "-r", out["registryName"], "-n", "sandbox-pull", quiet=True):
            az("acr", "token", "create", "-r", out["registryName"], "-n", "sandbox-pull", "--repository", "brigalow-sandbox", "content/read", "--no-passwords", "true")
        made = az("acr", "token", "credential", "generate", "-r", out["registryName"], "-n", "sandbox-pull", "--password1")
        store("sandbox-registry-password", made["passwords"][0]["value"], "Fetches the Brigalow sandbox image", website)


    def digest(repository, tag="1"):
        return out["registryServer"] + "/" + repository + "@" + az("acr", "repository", "show", "-n", out["registryName"], "--image", f"{repository}:{tag}", "--query", "digest")


    def postgres():
        if not az("acr", "repository", "show", "-n", out["registryName"], "--image", "postgres@" + POSTGRES, quiet=True):
            raise SystemExit("Nothing was changed. Your registry doesn't have the exact database tools that this version of Brigalow uses. Fetch them, then run this again:\n"
                             f"az acr import --subscription {a.subscription} -n {out['registryName']} --source docker.io/library/postgres@{POSTGRES} -t postgres:16-alpine --force")
        return for_the_website("postgres@" + POSTGRES, "postgres:16-alpine")


    copied = set()


    def for_the_website(image, tag):
        """Where the website and the database jobs fetch an image from. With a private registry, it's copied there first. Azure does
        that itself, because nothing outside the network can reach that registry, and it keeps the same digest."""
        if not out.get("privateRegistryName"):
            return f"{out['registryServer']}/{image}"
        if image not in copied:
            print(f"Copying {tag} to the private registry", flush=True)
            az("acr", "import", "-n", out["privateRegistryName"], "--registry", f"/subscriptions/{a.subscription}/resourceGroups/{a.group}/providers/Microsoft.ContainerRegistry/registries/{out['registryName']}",
               "--source", image, "-t", tag, "--force")
            copied.add(image)
        return f"{out['privateRegistryServer']}/{image}"


    def website_image():
        return for_the_website(digest("brigalow").split("/", 1)[1], "brigalow:1")


    def psql(name, sql):
        job(name, postgres(),
            ["sh", "-c", f'psql "host=$BRIGALOW_DB_HOST user=$BRIGALOW_DB_USER dbname=brigalow sslmode=require" -v ON_ERROR_STOP=1 -v app="$APP_PASSWORD" <<\'SQL\'\n{sql}\nSQL'], database)


    def set_app_password():
        psql("db-runtime", "SELECT 'CREATE ROLE brigalow_runtime LOGIN NOCREATEDB NOCREATEROLE' WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='brigalow_runtime')\\gexec\n"
                           "ALTER ROLE brigalow_runtime PASSWORD :'app';\nGRANT brigalow_app TO brigalow_runtime;")


    def job(name, image, command, settings=()):
        # The CLI's own job start sends an empty body, which the service rejects (415).
        base = f"https://management.azure.com/subscriptions/{a.subscription}/resourceGroups/{a.group}/providers/Microsoft.App/jobs/{name}"
        where = ("-g", a.group, "-n", name)
        by_hand = (f"See if it has finished:\naz containerapp job execution list {' '.join(where)} --subscription {a.subscription} -o table\n"
                   f"Then remove it, because it can read the database's passwords:\naz containerapp job delete {' '.join(where)} --yes --subscription {a.subscription}")
        left_alone = f"{name} may still be running, so it was left alone. {by_hand}"

        def runs():
            """What Azure knows of this job's runs, or None if it doesn't answer or there's no such job."""
            return az("rest", "--method", "get", "--url", base + "/executions?api-version=2024-03-01", quiet=True)

        def remove():
            try:
                az("containerapp", "job", "delete", *where, "--yes", parse=False)
            except (SystemExit, KeyboardInterrupt):
                print(f"Couldn't remove {name}. {by_hand}", flush=True)

        # Starting over would replace one that's still at work, and might remove it.
        if any_running(runs()):
            raise SystemExit(f"{name} is still running from an earlier time, so nothing was started. {by_hand}")
        try:
            deploy("job.bicep", {"jobName": name, "location": location, "image": image, "registryServer": out.get("privateRegistryServer") or out["registryServer"], "command": command,
                                 "settings": list(settings), "vaultName": out["vaultName"]}, name)
        except BaseException:
            print(f"{name} wasn't started, but it may have been made. {by_hand}", flush=True)
            raise
        try:
            run = az("rest", "--method", "post", "--url", base + "/start?api-version=2024-03-01", "--body", "{}")["name"]
        except KeyboardInterrupt:
            raise SystemExit(left_alone)
        except SystemExit:
            # Azure can start it and lose the reply.
            time.sleep(10)
            known = runs()
            if known is None or any_running(known):
                raise SystemExit(left_alone)
            remove()
            raise
        # A missed answer isn't a finished job, so this asks again.
        status = job_ending(lambda: az("rest", "--method", "get", "--url", f"{base}/executions/{run}?api-version=2024-03-01", quiet=True))
        if not status:
            raise SystemExit(left_alone)
        remove()
        print(name, status, flush=True)
        if status != "Succeeded":
            raise SystemExit(f"{name}: {status}\n{what_it_said(name, run)}")


    def what_it_said(name, run):
        query = job_query(run)
        by_hand = (f"To see why, choose Logs in the workspace {out.get('workspaceName', 'brigalow-logs')}, and run:\n{query}\n"
                   f"If that shows nothing, it was stopped after 30 minutes or never started. Azure's own notes say which:\n"
                   f'ContainerAppSystemLogs | where JobName == "{name}" | order by TimeGenerated desc | project TimeGenerated, Reason, Log | take 20')
        # This one sets a password, and Postgres can repeat a command that it couldn't read.
        if name == "db-runtime":
            return by_hand
        print("Waiting for what it said. Azure can take 12 minutes to hand it over. Press Ctrl+C to stop waiting.", flush=True)
        try:
            workspace = az("monitor", "log-analytics", "workspace", "show", "-g", a.group, "-n", out["workspaceName"], "--query", "customerId", quiet=True)
            for _ in range(24 if workspace else 0):
                lines = job_lines(az("rest", "--method", "post", "--url", f"https://api.loganalytics.io/v1/workspaces/{workspace}/query", "--resource", "https://api.loganalytics.io",
                                     "--body", json.dumps({"query": query}), quiet=True))
                if lines:
                    return "It said:\n" + "\n".join("  " + line for line in lines)
                time.sleep(30)
        except KeyboardInterrupt:
            pass
        return by_hand


    database = [{"name": "BRIGALOW_DB_HOST", "value": out["databaseHost"]}, {"name": "BRIGALOW_DB_USER", "value": "brigalow_owner"}, {"name": "BRIGALOW_BACKEND", "value": "disabled"}]
    if a.stage in ("passwords", "check-restore", "use-restored", "database"):
        # First, because some of these change a password before they need it.
        postgres()
    if a.stage == "prepare":
        az("group", "create", "-n", sandbox_group, "-l", location, "--tags", "app=brigalow", "purpose=signing-test")
        az("role", "assignment", "create", "--assignee-object-id", website, "--assignee-principal-type", "ServicePrincipal",
           "--role", out["containerInstancesRole"], "--scope", f"/subscriptions/{a.subscription}/resourceGroups/{sandbox_group}")
        for _, _, name, _ in key_bindings(state):
            deploy("key.bicep", {"vaultName": out["vaultName"], "keyName": name}, "brigalow-key-" + name)
        if not in_vault("secrets", "sandbox-registry-password"):
            new_registry_password()
        if not (work / "root.pem").exists():
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes", "-keyout", str(work / "root.key"), "-out", str(work / "root.pem"), "-days", "730",
                            "-subj", "/O=Brigalow test/CN=Brigalow Test Root", "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0", "-addext", "keyUsage=critical,keyCertSign,cRLSign"],
                           check=True, capture_output=True)
        print("prepared")
    elif a.stage == "new-key":
        project = project_called(state, a.for_project) if a.for_project else None
        mine = start_new_key(state["projects"][project] if project else state, a.key_name, key_names(state))
        state = {**state, "projects": {**state["projects"], project: mine}} if project else mine
        # Saved first, so running this again after a problem carries on with the same key.
        state_file.write_text(json.dumps(state))
        new = mine["next_script_key"]
        deploy("key.bicep", {"vaultName": out["vaultName"], "keyName": new["name"]}, "brigalow-key-" + new["name"])
        print(f"{new['name']} is in the vault. Run the app stage, then add it on Brigalow's Keys page with this ID: {new['id']}")
    elif a.stage == "finish-key":
        project = project_called(state, a.for_project) if a.for_project else None
        mine = finish_new_key(state["projects"][project] if project else state)
        state = {**state, "projects": {**state["projects"], project: mine}} if project else mine
        state_file.write_text(json.dumps(state))
        print(f"{mine['script_key_name']} is now the only script key{f' of {a.for_project}' if project else ''}. Run the app stage to disconnect {mine['old_script_key_names'][-1]}. Leave that one active in Brigalow, so people can still download files it signed.")
    elif a.stage == "migrate":
        # Upgrades: apply new migrations before deploying the image that needs them.
        job("db-migrate", website_image(), ["brigalow-admin", "migrate"], database)
    elif a.stage == "rename":
        assert a.organisation, "--organisation is required"
        job("db-rename", website_image(), ["sh", "-ec", "brigalow-admin org-rename --org $ORG --name \"$ORG_NAME\""],
            database + [{"name": "ORG", "value": state["org"]}, {"name": "ORG_NAME", "value": a.organisation}])
        print("Refresh Brigalow to see the new name. The certificate's own name is separate, and hasn't changed.")
    elif a.stage == "passwords":
        # New ones for the website's database login and the sandbox's registry login.
        # The website uses the old ones until the next app stage, so run that straight afterwards.
        new_app_password()
        set_app_password()
        new_registry_password()
        print("Now run the app stage. The website can't work properly until you do.")
    elif a.stage == "feed-password":
        assert a.feed, "--feed is required"
        value = (getpass.getpass(f"Password or token for {a.feed}: ") if sys.stdin.isatty() else sys.stdin.readline()).strip()
        assert value, "nothing was typed"
        store(feed_secret(a.feed), value, f"Threat feed: {a.feed}", website)
    elif a.stage == "webhook-key":
        value = webhook_key((getpass.getpass("Key that both systems will share: ") if sys.stdin.isatty() else sys.stdin.readline()).strip())
        store("webhook-key", value, "Signs the events Brigalow sends to another system", website)
    elif a.stage == "check-restore":
        # Reads a restored copy with the website's own limited login. Changes nothing.
        server = validate_server_name(a.server, out["databaseHost"])
        sql = (f"BEGIN; SELECT set_config('brigalow.org_id','{state['org']}',true); "
               "SELECT 'Audit entries: '||count(*)||', last: '||max(seq) FROM brigalow.audit_entries; SELECT 'Scripts: '||count(*) FROM brigalow.script_intakes; COMMIT;")
        job("db-check", postgres(), ["sh", "-c", f'PGPASSWORD="$APP_PASSWORD" psql "host=$DB user=brigalow_runtime dbname=brigalow sslmode=require" -v ON_ERROR_STOP=1 -At -c "{sql}"'],
            [{"name": "DB", "value": server + ".postgres.database.azure.com"}])
        print("The counts are in Log Analytics. See SOP 15 in docs/documents.")
    elif a.stage == "use-restored":
        # For a real disaster. The first server is left as it was, so this can be undone by naming that one. Naming the one
        # that's in use is fine too: it puts the passwords right, or finishes a move that stopped half way.
        server = validate_server_name(a.server, None)
        wait_until_ready(server)
        # The copy has the passwords from the time it was restored to. The owner gets a new one, and the website's login gets
        # the one it has now.
        owner = secrets.token_hex(24)
        set_owner_password(server, owner)
        store("db-owner-password", owner, "Brigalow database owner. Set-up jobs only", setup)
        host = server + ".postgres.database.azure.com"
        database[0]["value"] = host
        set_app_password()
        # A copy from before an upgrade has an older layout. Its audit log goes on from an earlier entry than the SIEM's, so it
        # says so. Not if it's the one that's in use, which has nothing missing.
        moving = host != out["databaseHost"]
        job("db-migrate", website_image(), ["sh", "-ec", MOVED] if moving else ["brigalow-admin", "migrate"],
            [*database, {"name": "ORG", "value": state["org"]}])
        state = {name: value for name, value in state.items() if name != "database_server"} if host == first_host else {**state, "database_server": server}
        state_file.write_text(json.dumps(state))
        print(f"{server} is ready. The site uses it once you run the app stage, so do that now. Then store the private folder again: it says which database this site has.")
        # The first one is the template's, so the azure stage looks after it.
        if state.get("database_server") and any(state.get("azure", {}).get(name) for name in OF_THE_DATABASE):
            if needs := own_settings(state["azure"], server, about_database(server), in_group, flag):
                print(needs)
    elif a.stage == "database":
        assert a.organisation, "--organisation is required"
        if not in_vault("secrets", "db-app-password"):
            new_app_password()
        # Azure's PostgreSQL 16 administrator already bypasses row security. Confirm it; never assume.
        psql("db-owner", "SELECT 1/(rolbypassrls AND rolcreaterole)::int FROM pg_roles WHERE rolname=current_user;")
        job("db-migrate", website_image(), ["sh", "-ec", "brigalow-admin migrate; brigalow-admin org-create --org $ORG --name \"$ORG_NAME\"; "
                                               "brigalow-admin project-create --org $ORG --project $PROJECT --name 'Internal scripts'"],
            database + [{"name": "ORG", "value": state["org"]}, {"name": "ORG_NAME", "value": a.organisation}, {"name": "PROJECT", "value": state["project"]}])
        set_app_password()
    else:
        entra = sign_in_settings(pathlib.Path(a.entra).read_text())
        teams = {"group_projects": team_groups(pathlib.Path(a.teams).read_text(), entra)} if a.teams else {}
        networks_allowed(a.allow)
        features = check_nothing_is_lost(state, a)
        wanted = further_projects(pathlib.Path(a.projects).read_text(), state["project"]) if a.projects else []
        known_before = set(state.get("projects", {}))
        state = connect_projects(state, wanted, a.project_gone, all_off="projects" in names_to_turn_off(a))
        uploads = {state["project"]: "the first project", **{one["project"]: one["name"] for one in wanted}}
        stamping, stamps = timestamp_services(a.tsa)
        if a.sentinel_workspace:
            workspace_fits(az("rest", "--method", "get", "--url", f"https://management.azure.com{a.sentinel_workspace}?api-version=2023-09-01", quiet=True), location)
        # Before anything changes, so a mistake in the file leaves the site as it was.
        builds = json.loads(pathlib.Path(a.pipelines).read_text()) if a.pipelines else []
        further = {project: name for project, name in uploads.items() if project != state["project"]}
        trusted = pipelines.authorities(builds, state["org"], state["project"], pipelines.had_before(state), further) if a.pipelines else []
        if trusted:
            print(pipelines.to_protect(trusted, further), flush=True)
        for one in teams.get("group_projects", []):
            if one["project"] not in uploads:
                print(f"Check the --teams file: nobody can upload to project {one['project']}, so a group with a role there may have the wrong ID.", flush=True)
        tenant = az("account", "show")["tenantId"]
        version = lambda key: in_vault("keys", key)["keyUriWithVersion"].rsplit("/", 1)[1]
        q = json.dumps
        auto, review = parse_policies(a.policies or "scripts-auto,scripts-review")
        own = own_policies(a, auto)
        for one in wanted:
            # An older copy of the private folder wouldn't know which ID Brigalow has for this key.
            if one["project"] not in known_before and in_vault("keys", name := state["projects"][one["project"]]["script_key_name"]):
                raise SystemExit(f"Nothing was changed. The vault already has a key called {name}, and {state_file} doesn't know it. If this is an older copy of the private folder, get the newest one from wherever your team keeps it. Otherwise give {one['name']} another name")
        certificates = [{"name": "root", "value": (work / "root.pem").read_text().strip() + "\n"}]
        extra = ""
        # In the same repository, so the login that fetches the Linux one can fetch this too.
        windows = f"\nwindows_image = {q(digest('brigalow-sandbox', 'windows'))}" if a.windows_sandbox else ""
        logo = ""
        if a.logo:
            certificates.append({"name": "logo", "value": logo_text(pathlib.Path(a.logo)), "file": "logo"})
            logo = 'logo_file = "/run/brigalow/logo"\n'
        if a.webhook:
            extra += render_webhook(state["org"], a.webhook, a.webhook_events, f"{out['vaultUrl'].rstrip('/')}/secrets/webhook-key", out["identityClientId"])
            if not in_vault("secrets", "webhook-key"):
                raise SystemExit("The other system's key isn't in Key Vault yet. Run --stage webhook-key first")
        if a.artifact_signing:
            signing = json.loads(pathlib.Path(a.artifact_signing).read_text())
            certificates.append({"name": "signing-root", "value": pathlib.Path(signing["root"]).read_text()})
            extra += f"""
[[trust_anchors]]
name = "Azure Artifact Signing"
tier = "private"
file = "/run/brigalow/signing-root.pem"

[artifact_signing]
url = {q(signing["url"])}
client_id = {q(out["identityClientId"])}
""" + "".join(f"""
[[artifact_signing.bindings]]
id = {q(b["id"])}
org = {q(state["org"])}
project = {q(state["project"])}
purpose = {q(b["purpose"])}
account = {q(b["account"])}
profile = {q(b["profile"])}
""" for b in signing["profiles"])
        extra += stamping
        certificates += stamps
        support = {k: getattr(a, "support_" + k) for k in ("name", "email", "phone", "url") if getattr(a, "support_" + k)}
        if support:
            extra += "\n[support]\n" + "".join(f"{k} = {q(v)}\n" for k, v in support.items())
        if a.sentinel:
            if a.sentinel_workspace:
                make_table(az, a.sentinel_workspace)
            optional = ({"securityWorkspaceId": a.sentinel_workspace} if a.sentinel_workspace else {}) | ({"privateScope": out["monitorScope"]} if out.get("monitorScope") else {})
            siem = deploy("sentinel.bicep", {"location": location, "workspaceName": out["workspaceName"], "identityName": out["identityId"].rsplit("/", 1)[1], **optional}, "brigalow-sentinel")
            extra += f"""
[[siem]]
org = {q(state["org"])}
name = "Microsoft Sentinel"

[siem.to]
kind = "sentinel"
endpoint = {q(siem["endpoint"]["value"])}
rule_id = {q(siem["ruleId"]["value"])}
stream = "Custom-Brigalow"
client_id = {q(out["identityClientId"])}
"""
        if bool(a.email_tenant) != bool(a.email_app) or a.email_app and not a.email_from:
            raise SystemExit("A mailbox in another tenant needs --email-from, --email-tenant and --email-app")
        if a.email_from:
            extra += f"""
[[email]]
org = {q(state["org"])}
from = {q(a.email_from)}
client_id = {q(out["identityClientId"])}
time_zone = {q(a.time_zone)}
""" + (f"tenant_id = {q(a.email_tenant)}\napp_id = {q(a.email_app)}\n" if a.email_app else "")
        used = set()
        for feed in json.loads(pathlib.Path(a.threat_feeds).read_text()) if a.threat_feeds else []:
            secret_url = None
            client_id = None
            if password := feed.pop("password", None):
                name = feed_secret(feed["name"])
                if password != "key-vault":
                    raise SystemExit(f"{a.threat_feeds} mustn't hold a password. Write \"password\": \"key-vault\", and store the real one with --stage feed-password")
                if name in used:
                    raise SystemExit("Two threat feeds have names that are too alike. Rename one")
                if not in_vault("secrets", name):
                    raise SystemExit(f"{feed['name']} has no password yet. Run --stage feed-password --feed \"{feed['name']}\" first")
                used.add(name)
                secret_url = f"{out['vaultUrl'].rstrip('/')}/secrets/{name}"
                client_id = out["identityClientId"]
            extra += render_threat_feed(state["org"], feed, secret_url, client_id)
        state = choose_without_review(state, a.without_review)
        state = choose_lock(state, a.lock_after)
        state = choose_second_person(state, a.second_person)
        state = choose_marking(state, a.marking)
        state_file.write_text(json.dumps(state))
        keys = key_bindings(state, wanted)
        # Once the IDs are written down, so that running this again after a problem carries on with the same keys.
        for name in [name for _, _, name, project in keys if project != state["project"]]:
            if not in_vault("keys", name):
                deploy("key.bicep", {"vaultName": out["vaultName"], "keyName": name}, "brigalow-key-" + name)
        config = f"""mode = "production"
bind = "0.0.0.0:8080"
db_host = {q(out["databaseHost"])}
db_user = "brigalow_runtime"
backend = "azure_key_vault"
backend_id = {q(state.get("vault_label", FIRST_LABEL))}
{logo}
[[trust_anchors]]
name = {q(certificate_name(work / "root.pem"))}
tier = "private"
file = "/run/brigalow/root.pem"

[key_vault]
url = {q(out["vaultUrl"])}
client_id = {q(out["identityClientId"])}
""" + "".join(f"""
[[key_vault.bindings]]
id = {q(key)}
org = {q(state["org"])}
project = {q(project)}
purpose = {q(purpose)}
key_name = {q(vault_key)}
key_version = {q(version(vault_key))}
""" for key, purpose, vault_key, project in keys) + f"""
[intake]
{limits(a)}

[intake.scanner]
kind = "azure_container_instances"
client_id = {q(out["identityClientId"])}
subscription = {q(a.subscription)}
resource_group = {q(sandbox_group)}
location = {q(location)}
subnet_id = {q(out["sandboxSubnetId"])}
image = {q(digest("brigalow-sandbox"))}{windows}
registry_server = {q(out["registryServer"])}
registry_username = "sandbox-pull"
""" + takes_uploads(state["org"], state["project"], auto, review, a.macros, a.programs, state["without_review"], own) + "".join(
            takes_uploads(state["org"], one["project"], one["auto"], one["review"], one["macros"], one["programs"], one["without_review"], one["own"]) for one in wanted) + extra + session_rules(state) + second_person_rule(state) + marking_rule(state) + revocation_rule(a.revocation_list)
        url = f"https://brigalow.{out['domain']}"
        login = f"https://login.microsoftonline.com/{tenant}"
        # Optional: people already signed in to the Azure CLI can use it instead of a browser.
        cli = {"cli": {"scope": entra["cli_scope"], "clients": ["04b07795-8ddb-461a-bbee-02f9e1bf7b46"]}} if entra.get("cli_scope") else {}
        identity = {"public_url": url, "authorities": [{
            "org_id": state["org"], "name": "entra", "issuer": login + "/v2.0", "jwks_url": login + "/discovery/v2.0/keys",
            "human": {"client_id": entra["client_id"], "scope": "openid profile", "subject_claim": "oid", **cli, "authorization_url": login + "/oauth2/v2.0/authorize", "token_url": login + "/oauth2/v2.0/token", **sign_out(state, login),
                      "group_roles": {entra["admins"]: "org_admin", entra["custodians"]: "key_custodian", entra["submitters"]: "submitter", entra["approvers"]: "approver"}, **teams}}, *trusted]}
        deploy("app.bicep", {"location": location, "image": website_image(), "registryServer": out.get("privateRegistryServer") or out["registryServer"], "allowedAddresses": a.allow, "config": config,
                             "identityConfig": json.dumps(identity), "certificates": certificates, "vaultName": out["vaultName"]}, "brigalow-app")
        wait_until_serving()
        # Only once it's worked, so a run that failed is compared with the last one that didn't.
        on = {"projects_on": [one["project"] for one in wanted]} if state.get("projects") else {}
        state_file.write_text(json.dumps({**state, **on, "features": features, "pipelines_not_asked": pipelines.not_asked(builds)}))
        print(url, "sign in at", f"{url}/auth/{state['org']}/entra/login")
        print("Protective marking:", MARKINGS.get(state.get("marking"), "none. --marking adds one"))
        print("Policies and keys:", "a second person has to confirm each one" if state.get("second_person") else "one administrator or key custodian can make each one alone. --second-person on changes that")
        print("Sessions lock after:", f"{state['lock_after']} minutes without use" if state.get("lock_after") else "never. They end after an hour. Choose --lock-after 15 to change that")
        print("Signed with no person reading them:", WITHOUT_REVIEW[state["without_review"]])
        if wanted:
            print(about_projects(state, wanted))


if __name__ == "__main__":
    main()
