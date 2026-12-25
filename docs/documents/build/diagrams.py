"""Every diagram in the documents. Run through build.py."""
from draw import INK, Diagram, lanes

ORANGE, CYAN, GREEN, RED, AMBER = "#c4570a", "#1f77a8", "#2c7a46", "#b3261e", "#a86a00"


def sign_parts():
    d = Diagram("sign-parts", "What is inside a signed script", 760, 352)
    d.box("file", 10, 10, 330, 330, style="soft", round=8)
    d.label(26, 34, "Get-Total.ps1", 13, True, INK)
    d.box("code", 26, 48, 298, 96, "", "param([string]$Name = \"team\")\n$total = 1..10 | Measure-Object -Sum\nWrite-Output \"Hello $Name, the ...\"", "plain", 12, align="left", mono=True)
    d.box("block", 26, 160, 298, 164, "", "# SIG # Begin signature block\n# MIIL2QYJKoZIhvcNAQcCoIILyjCC...\n# BgEEAYI3AgEEoGswaTA0BgorBgEE...\n# KX7zUQIBAAIBAAIBAAIBAAIBADAx...\n#   (about 60 lines like these)\n# SIG # End signature block", "orange", 12, align="left", mono=True)
    d.box("a", 400, 10, 350, 58, "The script itself", "Exactly as it was uploaded. Nothing in it changes.", align="left")
    d.box("b", 400, 80, 350, 58, "Fingerprint", "A SHA-256 number worked out from the script", "orange", align="left")
    d.box("c", 400, 150, 350, 58, "Certificate", "Whose signature this is, and who vouches for them", "orange", align="left")
    d.box("e", 400, 220, 350, 58, "Signature", "Made by a key that never leaves the HSM", "orange", align="left")
    d.box("f", 400, 290, 350, 50, "Timestamp (optional)", "When it was signed, from another service", "orange", align="left")
    d.arrow("code r", "a l", via=[(370, 96), (370, 39)])
    d.arrow("block r", "b l", via=[(370, 242), (370, 109)], colour=ORANGE)
    d.arrow("block r", "c l", via=[(370, 242), (370, 179)], colour=ORANGE)
    d.arrow("block r", "e l", via=[(370, 242), (370, 249)], colour=ORANGE)
    d.arrow("block r", "f l", via=[(370, 242), (370, 315)], colour=ORANGE)
    return d


def sign_make():
    d = Diagram("sign-make", "How a signature is made", 760, 268)
    top, w, h = 40, 132, 82
    for i, (k, head, body, style) in enumerate((
            ("s", "1. File", "The exact one that was checked", "plain"),
            ("f", "2. Fingerprint", "Brigalow works out its SHA-256 number", "plain"),
            ("k", "3. Sign", "The HSM signs the fingerprint", "dark"),
            ("t", "4. Timestamp", "If it's turned on, another service signs the time", "plain"),
            ("o", "5. Signed copy", "The signature is added to a copy", "good"))):
        d.box(k, 8 + i * 153, top, w, h, head, body, style)
    for a, b in ("sf", "fk", "kt", "to"):
        d.arrow(f"{a} r", f"{b} l")
    d.box("hsm", 262, 168, 236, 88, "Azure Key Vault HSM", "Holds the private key. It can use the key, but nobody can copy it out, including administrators.", "cyan")
    d.arrow("hsm t", "k b", colour=CYAN)
    d.label(8, 188, "The file never goes to the HSM or the timestamp service. They only see fingerprints.", 11.5, room=226)
    d.box("orig", 530, 178, 222, 68, "Your original", "stays as it was. Use the signed copy.", "soft", dash=True)
    return d


def macro_parts():
    d = Diagram("macro-parts", "What happens to each part of an Office file", 760, 350)
    d.label(10, 22, "Your file", 13, True, INK)
    d.label(400, 22, "The signed copy", 13, True, INK)
    rows = (("text", "Cells, text and pictures", "", "plain", "Kept, but not read or signed", "They can change later, and the signature won't show it", "soft"),
            ("code", "Macros and forms", "The code people can read", "orange", "Kept, and signed", "A person reads them first. Changing them breaks the signature", "good"),
            ("comp", "Compiled copy of the macros", "Office makes this, and people can't read it", "plain", "Removed", "It could differ from the code the reviewer reads", "bad"),
            ("old", "Any older signature", "", "plain", "Removed", "It wouldn't match any more", "bad"))
    for i, (k, head, body, style, after, why, result) in enumerate(rows):
        y = 36 + i * 62
        d.box(k, 10, y, 300, 50, head, body, style, align="left")
        d.box(k + "x", 400, y, 350, 50, after, why, result, align="left", dash=result == "soft")
        d.arrow(f"{k} r", f"{k}x l", colour={"good": GREEN, "bad": RED}.get(result, INK))
    d.box("sig", 400, 288, 350, 50, "New signature", "Made by a key that never leaves the HSM", "orange", align="left")
    d.label(10, 306, "Brigalow adds one signature of its own. It covers only the macros and forms.", 11.5, room=300)
    return d


def sign_check():
    d = Diagram("sign-check", "What Windows checks before it runs a signed script", 760, 430)
    rows = (("q1", "Is there a signature?", "NotSigned", "The original, or a copy someone changed or saved"),
            ("q2", "Does the fingerprint still match?", "HashMismatch", "Something changed after it was signed"),
            ("q3", "Is the certificate trusted here?", "UnknownError", "This computer hasn't been set up for your certificate"),
            ("q4", "Is the certificate still in date?", "UnknownError", "It has expired, and there's no timestamp"))
    d.box("start", 20, 10, 230, 40, "Someone runs a script", style="dark")
    for i, (k, q, status, why) in enumerate(rows):
        y = 78 + i * 74
        d.box(k, 20, y, 230, 50, q, style="cyan")
        d.box(k + "x", 380, y, 370, 50, status, why, "bad", align="left")
        d.arrow(f"{k} r", f"{k}x l", "No", colour=RED)
        d.arrow(f"{'start' if i == 0 else rows[i - 1][0]} b", f"{k} t", "" if i == 0 else "Yes", at=(143, y - 12), anchor="start")
    d.box("ok", 20, 378, 230, 44, "Valid", "Windows runs it", "good")
    d.arrow("q4 b", "ok t", "Yes", colour=GREEN, at=(143, 366), anchor="start")
    d.box("note", 380, 378, 370, 44, "", "AllSigned refuses anything that isn't Valid. It also asks about a publisher that isn't in Trusted Publishers.", "soft", 11.5, align="left")
    return d


def sign_trust():
    d = Diagram("sign-trust", "Why a computer trusts the signature", 760, 372)
    d.box("org", 10, 10, 350, 352, "What your organisation makes", style="soft", top=True, align="left", round=8)
    d.box("pc", 400, 10, 350, 352, "What each computer is given, by Group Policy or Intune", style="soft", top=True, align="left", round=8)
    d.box("root", 40, 48, 290, 60, "Root certificate", "Your certificate authority. It vouches for the certificates below it.", "dark")
    d.box("leaf", 40, 146, 290, 64, "Script signing certificate", "Names your organisation as the publisher and matches the key in the HSM", "orange")
    d.box("script", 40, 256, 290, 60, "Signed script", "Carries the signing certificate inside its signature", "good")
    d.arrow("root b", "leaf t", "vouches for")
    d.arrow("leaf b", "script t", "signed by its key")
    d.box("tr", 430, 48, 290, 60, "Trusted Root Certification Authorities", "Holds the root certificate", "cyan")
    d.box("tp", 430, 146, 290, 64, "Trusted Publishers", "Holds the signing certificate, so Windows runs its scripts without asking", "cyan")
    d.box("run", 430, 256, 290, 60, "Windows checks the script", "Both are in place, so the status is Valid", "good")
    d.arrow("root r", "tr l", "install", dash=True)
    d.arrow("leaf r", "tp l", "install", dash=True)
    d.arrow("script r", "run l", "run", colour=GREEN)
    d.arrow("tr b", "tp t", head=False)
    d.arrow("tp b", "run t")
    d.label(40, 344, "The private key is in none of these. It stays in the HSM.", 11.5, True, INK)
    return d


def sign_expiry():
    d = Diagram("sign-expiry", "What a timestamp changes", 760, 236)
    d.label(10, 24, "Without a timestamp", 12.5, True, INK)
    d.box("a", 10, 34, 400, 40, "Valid", style="good")
    d.box("b", 410, 34, 340, 40, "Stops being valid when the certificate expires", style="bad")
    d.label(10, 112, "With a timestamp", 12.5, True, INK)
    d.box("c", 10, 122, 400, 40, "Valid", style="good")
    d.box("e", 410, 122, 340, 40, "Still valid: it was signed before then", style="good")
    d.line(10, 186, 750, 186, INK, wide=1.6)
    for x, t, anchor in ((60, "Script signed", "middle"), (410, "Certificate expires", "middle"), (720, "Later", "middle")):
        d.line(x, 180, x, 192, INK, wide=1.6)
        d.label(x, 210, t, 11.5, True, INK, anchor)
    d.line(410, 28, 410, 180, "#b3261e", True)
    return d


def journey():
    people = (("a", "Author", "orange"), ("r", "Reviewer", "orange"), ("b", "Brigalow", "dark"), ("s", "Sandbox", "cyan"), ("h", "HSM", "cyan"))
    steps = (("up", "a", 0, "Uploads a script", "", "plain"), ("rec", "b", 0, "Stores and records it", "", "plain"),
             ("scan", "s", 1, "Scans, reads and runs it", "No network", "plain"), ("dec", "b", 2, "Decides from the evidence", "", "dark"),
             ("rev", "r", 3, "Reads it and decides", "Never the author", "plain"), ("sig", "h", 4, "Signs the fingerprint", "", "plain"),
             ("add", "b", 4, "Adds the signature", "Checks it again", "plain"), ("get", "a", 4, "Downloads the signed copy", "", "good"),
             ("no", "a", 2, "Blocked", "Dangerous. Told how to fix it", "bad"), ("nor", "a", 3, "Rejected", "Told the reason", "bad"))
    links = [("up", "rec"), ("rec", "scan"), ("scan", "dec"), ("dec", "rev", "risky", AMBER), ("dec", "no", "", RED),
             ]
    d = lanes("journey", "A script's journey, and who does what", people, steps, links, row=88)
    d.arrow("dec r:0.7", "add l:0.7", "harmless", colour=GREEN, room=70)
    x, y, w, h, _ = d.boxes["rev"]
    d.arrow("rev t", "nor b", colour=RED)
    d.arrow("rev r", "add l:0.25", "yes", colour=GREEN, via=[(x + w + 9, y + h / 2), (x + w + 9, d.boxes["add"][1] + h * 0.25)], at=(x + w + 9, y + h + 11), room=40)
    d.arrow("add b", "sig t", both=True)
    d.arrow("add t", "get b", colour=GREEN)
    return d


def context():
    d = Diagram("context", "Brigalow and what it connects to", 760, 470)
    d.box("b", 270, 160, 220, 130, "Brigalow", "Checks files, applies your rules, gets them signed and records everything", "dark", 14)
    for k, y, head, body, at, bend, style in (
            ("dev", 10, "Authors", "Upload files and download signed copies", 0.15, 245, "orange"),
            ("rev", 118, "Reviewers", "Decide on risky scripts, and all macros and programs", 0.4, 218, "orange"),
            ("adm", 226, "Administrators and auditors", "Manage people, read the audit log", 0.62, 218, "orange"),
            ("ci", 372, "Build pipelines", "Submit files or fingerprints through the API", 0.88, 245, "plain")):
        d.box(k, 10, y, 180, 74, head, body, style)
        ax, ay = d._side(k, "r")[:2]
        bx, by = d._side("b", f"l:{at}")[:2]
        d.arrow(f"{k} r", f"b l:{at}", via=[(bend, ay), (bend, by)])
    for k, y, head, body, at, bend, style in (
            ("idp", 6, "Microsoft Entra ID", "Who people are, and their groups", 0.1, 506, "cyan"),
            ("hsm", 84, "Azure Key Vault HSM", "Holds the key and signs fingerprints", 0.26, 524, "cyan"),
            ("siem", 162, "SIEM", "Sentinel, Splunk or another", 0.42, 542, "cyan"),
            ("mail", 240, "Email", "Microsoft 365, through Graph", 0.58, 542, "plain"),
            ("intel", 318, "Threat feeds", "Lists of what attackers use", 0.74, 524, "plain"),
            ("tsa", 396, "Timestamp service", "Confirms when it was signed", 0.9, 506, "plain")):
        d.box(k, 570, y, 180, 64, head, body, style)
        ax, ay = d._side("b", f"r:{at}")[:2]
        bx, by = d._side(k, "l")[:2]
        d.arrow(f"b r:{at}", f"{k} l", via=[(bend, ay), (bend, by)])
    d.box("win", 270, 372, 220, 74, "Windows computers", "Use the signed copy. They never contact Brigalow.", "soft", dash=True)
    d.arrow("b b", "win t", "signed files", dash=True, room=200)
    return d


def components():
    d = Diagram("components", "Inside Brigalow", 760, 470)
    d.box("srv", 10, 84, 560, 292, "brigalow-server", style="soft", top=True, align="left", round=8, size=13)
    d.box("web", 10, 10, 270, 48, "Browser", "Server-made pages. No code from other sites", "orange")
    d.box("cli", 300, 10, 270, 48, "brig command line, GitHub Action", "Signs any file by its fingerprint", "orange")
    boxes = (("ui", 26, 118, "Site", "Pages, sessions, guides"), ("api", 206, 118, "API", "Tokens, size and rate limits"), ("auth", 386, 118, "Identity", "Entra sign-in, roles, blocks"),
             ("intake", 26, 206, "Script portal", "Uploads, scans, verdicts"), ("policy", 206, 206, "Policies and approvals", "Who may sign what, and who must agree"), ("feed", 386, 206, "SIEM feeds", "Sends every audit entry in order"),
             ("sign", 206, 294, "Signing worker", "Runs each approved signature once"), ("core", 26, 294, "brigalow-core", "The rules. No network or disk access"), ("cry", 386, 294, "brigalow-crypto", "Builds and checks signatures"))
    for k, x, y, head, body in boxes:
        d.box(k, x, y, 168, 68, head, body, "dark" if k == "core" else "plain")
    d.arrow("web b:0.556", "ui t:0.796")
    d.arrow("cli b:0.21", "api t:0.897")
    for k, y, head, body, frm in (("db", 206, "PostgreSQL", "All records. The app can add audit entries, never change them", "feed"), ("sb", 118, "Sandbox", "One throwaway container for each upload", None), ("kv", 294, "Key Vault HSM", "Signs fingerprints", "cry")):
        d.box(k, 620, y, 130, 76 if k != "kv" else 68, head, body, "cyan")
    d.arrow("srv r:0.42", "db l", via=[(595, 206.6), (595, 244)], both=True)
    d.arrow("srv r:0.25", "sb l", both=True)
    d.arrow("cry r", "kv l", both=True)
    d.box("op", 10, 400, 560, 58, "Tools run by an operator, never by the website", "brigalow-admin (database set-up), brigalow-audit (signed checkpoints), brigalow-ca (optional private certificate authority)", "soft", dash=True)
    d.arrow("op r", "db b", via=[(595, 429), (595, 288), (685, 288)], dash=True)
    return d


def azure():
    d = Diagram("azure", "What the templates create in Azure", 760, 666)
    d.node("people", 20, 8, 260, 50, "browser", "Your people", "On networks you allow", "orange")
    d.node("entra", 510, 8, 230, 50, "entra-id", "Microsoft Entra ID", "Sign-in and groups")
    d.zone("sub", 6, 78, 748, 582, "Your subscription, in Australia", "subscription")
    d.zone("rg", 20, 112, 720, 420, "rg-brigalow", "resource-group", "plain", True)
    d.zone("net", 34, 146, 414, 372, "Virtual network 10.60.0.0/16", "virtual-network", "cyan")
    d.zone("env", 48, 178, 386, 96, "Container Apps environment", "container-apps-environment", "plain")
    d.node("app", 64, 208, 208, 54, "container-app", "Brigalow", "One copy, port 8080", "dark")
    d.node("id", 284, 208, 138, 54, "managed-identity", "Managed identity", "", "plain", 11)
    d.node("pe", 284, 294, 150, 54, "private-endpoint", "Private endpoint", "", size=11)
    d.node("pg", 48, 428, 180, 72, "postgresql", "Azure Database for PostgreSQL", "Private address only", size=11)
    d.node("dns", 246, 428, 188, 72, "dns-zone", "Private DNS zones", "For the database and vault", size=11)
    d.node("kv", 500, 150, 226, 62, "key-vault", "Key Vault Premium", "Signing keys and every password")
    d.node("acr", 500, 226, 226, 62, "container-registry", "Container Registry", "Brigalow and sandbox images")
    d.box("dce", 500, 302, 226, 62, "Data collection endpoint", "Where audit entries are sent")
    d.node("dcr", 500, 378, 226, 62, "data-collection-rule", "Data collection rule", "The only way in to the audit table")
    d.node("law", 500, 454, 226, 62, "log-analytics", "Log Analytics workspace", "Audit table and app logs")
    d.zone("rg2", 20, 546, 720, 102, "rg-brigalow-sandbox", "resource-group", "plain", True)
    d.node("aci", 64, 578, 268, 58, "container-instances", "Container Instances", "One per upload, deleted afterwards", "bad")
    d.box("aciw", 360, 578, 366, 58, "", "Runs in the network's sandbox subnet. It has no identity and no way out.", "soft", 12, align="left")
    d.arrow("people b:0.915", "app t:0.933", "HTTPS", at=(258, 92))
    d.arrow("people r", "entra l", "sign in")
    d.arrow("app b:0.35", "pg t:0.495", "TLS", at=(137, 372))
    d.arrow("app r", "id l", head=False)
    d.arrow("id b:0.54", "pe t:0.5")
    d.arrow("pe r", "kv l", via=[(482, 321), (482, 181)])
    d.arrow("id r", "acr l", via=[(462, 235), (462, 257)])
    d.arrow("id r", "dce l", via=[(462, 235), (462, 333)])
    d.arrow("dce b", "dcr t")
    d.arrow("dcr b", "law t")
    d.arrow("app b:0.85", "aci t:0.66", "8088", at=(240, 372))
    return d


def azure_network():
    d = Diagram("azure-network", "The network, and what may talk to what", 760, 512)
    d.node("in", 8, 58, 160, 55.6, "browser", "Your networks", "The --allow list", "orange")
    d.zone("net", 216, 8, 536, 496, "Virtual network 10.60.0.0/16", "virtual-network")
    d.zone("s1", 232, 42, 504, 88, "app 10.60.0.0/23", "subnet", "plain")
    d.node("app", 250, 72, 210, 46, "container-app", "Brigalow", "", "dark")
    d.zone("s2", 232, 172, 504, 100, "sandbox 10.60.2.0/24", "subnet", "bad")
    d.node("aci", 250, 206, 210, 52, "container-instances", "Container Instances", "One per upload")
    d.node("nsg", 486, 206, 236, 52, "nsg", "Network security group", "In: 8088 from app. Out: nothing, not even DNS", size=11)
    d.zone("s3", 232, 314, 504, 78, "database 10.60.3.0/28", "subnet", "cyan")
    d.node("pg", 250, 342, 210, 42, "postgresql", "PostgreSQL 16", "")
    d.arrow("in r", "app l:0.3", "443", at=(204, 72), room=36)
    d.arrow("app b:0.85", "aci t:0.85", "8088", at=(428.5, 151))
    d.arrow("app l:0.8", "pg l", "5432", via=[(224, 108.8), (224, 363)], at=(224, 292))
    d.zone("s4", 232, 412, 504, 82, "private 10.60.4.0/27", "subnet", "cyan")
    d.node("pe", 250, 442, 210, 42, "private-endpoint", "Private endpoint", "")
    d.node("ent", 8, 172, 160, 50, "entra-id", "Microsoft Entra ID", "", size=11.5)
    d.box("dce", 8, 236, 160, 50, "Data collection endpoint", "", size=11.5)
    d.label(8, 308, "HTTPS out to these", 11, room=170)
    d.node("kv", 8, 438, 160, 50, "key-vault", "Key Vault", "Closed to the internet", size=11.5)
    d.arrow("app l:0.55", "ent r", via=[(188, 97.3), (188, 197)])
    d.arrow("app l:0.55", "dce r", via=[(188, 97.3), (188, 261)])
    d.arrow("app r:0.5", "pe r", "443", via=[(744, 95), (744, 463)], at=(600, 95))
    d.arrow("pe l", "kv r")
    return d


def azure_identity():
    d = Diagram("azure-identity", "Who can do what in Azure", 760, 480)
    d.node("app", 8, 134, 200, 58, "managed-identity", "Brigalow's managed identity", "No password to steal", "dark", 11.5)
    d.node("job", 8, 366, 200, 58, "managed-identity", "Set-up jobs' identity", "Database jobs, not the website", "orange", 11.5)
    for k, y, icon, head, body in (("kv", 8, "key-vault", "Signing keys in Key Vault", "Read and sign only. Can't change, copy or delete keys"), ("pw", 72, "key-vault", "Its own passwords in Key Vault", "Key Vault Secrets User, on each one separately"),
                                   ("acr", 136, "container-registry", "Container Registry", "AcrPull: fetch images"), ("rg", 200, "resource-group", "Sandbox resource group", "Create and delete containers there, nowhere else"),
                                   ("dcr", 264, "data-collection-rule", "Data collection rule", "Monitoring Metrics Publisher: add log entries")):
        d.node(k, 400, y, 352, 54, icon, head, body)
        d.arrow("app r", f"{k} l", via=[(300, 163), (300, y + 27)] if y != 136 else ())
    d.node("own", 400, 344, 352, 54, "key-vault", "Database passwords in Key Vault", "The only identity that can read the owner's", "orange")
    d.node("acr2", 400, 408, 352, 54, "container-registry", "Container Registry", "AcrPull: fetch images", "orange")
    for k, y in (("own", 371), ("acr2", 435)):
        d.arrow("job r", f"{k} l", via=[(300, 395), (300, y)], colour=ORANGE)
    return d


def azure_logging():
    d = Diagram("azure-logging", "How audit entries reach Microsoft Sentinel", 760, 236)
    d.node("app", 8, 20, 128, 74, "container-app", "Brigalow", "Signs in as itself", "dark", 11.5)
    d.box("dce", 164, 20, 124, 74, "Data collection endpoint", "HTTPS only", size=11.5)
    d.node("dcr", 316, 20, 136, 74, "data-collection-rule", "Data collection rule", "Brigalow only", size=11.5)
    d.node("law", 480, 20, 128, 74, "log-analytics", "Log Analytics", "Brigalow_CL", size=11.5)
    d.node("sen", 636, 20, 116, 74, "sentinel", "Microsoft Sentinel", "", "good", 11.5)
    d.arrow("app r", "dce l")
    d.arrow("dce r", "dcr l")
    d.arrow("dcr r", "law l")
    d.arrow("law r", "sen l")
    d.node("kv", 8, 150, 200, 62, "key-vault", "Key Vault", "Every signature and password read", size=11.5)
    d.node("diag", 256, 150, 172, 62, "diagnostics", "Diagnostic settings", "Pass on what the vault did", size=11.5)
    d.node("al", 636, 150, 116, 62, "alerts", "Alerts", "You add this", "warn", 11.5, True)
    d.arrow("kv r", "diag l")
    d.arrow("diag r", "law b", via=[(544, 181)])
    d.arrow("sen b", "al t", dash=True)
    return d


def azure_production():
    d = Diagram("azure-production", "A production design to aim for", 760, 560)
    d.zone("on", 8, 8, 176, 150, "Your offices")
    d.node("pc", 20, 42, 152, 46, "devices", "Staff computers", "", "orange", 11.5)
    d.node("er", 20, 100, 152, 46, "expressroute", "ExpressRoute or VPN", "", size=11)
    d.arrow("pc b", "er t")
    d.zone("hub", 226, 8, 200, 150, "Hub network", "virtual-network", "cyan")
    d.node("fw", 238, 42, 176, 46, "firewall", "Azure Firewall", "", size=11.5)
    d.node("hd", 238, 100, 176, 46, "dns-zone", "Private DNS zones", "", size=11.5)
    d.zone("ent", 468, 8, 284, 150, "Microsoft Entra ID", "entra-id")
    d.node("ca", 480, 42, 260, 46, "conditional-access", "Conditional Access", "MFA and a managed computer", size=11.5)
    d.node("pim", 480, 100, 260, 46, "pim", "Privileged Identity Management", "Admin roles for a limited time", size=11)
    d.zone("sub", 8, 186, 744, 366, "Production subscription", "subscription")
    d.zone("net", 22, 220, 452, 236, "Brigalow network", "virtual-network", "cyan")
    d.node("app", 38, 254, 196, 58, "container-app", "Brigalow", "Internal address only", "dark")
    d.node("aci", 38, 380, 196, 58, "container-instances", "Container Instances", "Sandbox. No way out", "bad", 11.5)
    d.node("pg", 262, 380, 196, 58, "postgresql", "PostgreSQL", "Zone redundant, 35 days of backups", size=11.5)
    d.node("pe", 262, 254, 196, 58, "private-endpoint", "Private endpoints", "Vault, registry and logs", size=11.5)
    d.node("kv", 520, 226, 218, 58, "key-vault", "Key Vault Premium", "Public access off, purge protection on", size=11.5)
    d.node("acr", 520, 296, 218, 58, "container-registry", "Container Registry", "Premium, public access off", size=11.5)
    d.node("law", 520, 366, 218, 58, "log-analytics", "Security team's workspace", "Kept as long as you must", size=11.5)
    d.node("sen", 520, 436, 218, 58, "sentinel", "Microsoft Sentinel", "Alerts to your security team", "good", 11.5)
    d.node("pol", 22, 480, 214, 58, "policy", "Azure Policy", "Australian regions only", size=11.5)
    d.node("mon", 260, 480, 214, 58, "monitor", "Azure Monitor", "Tells you if it stops", size=11.5)
    d.arrow("er r", "fw l", via=[(205, 123), (205, 65)])
    d.arrow("hub b:0.03", "app t:0.99")
    d.arrow("app b", "aci t", "8088")
    d.arrow("app r:0.8", "pg t", via=[(248, 300.4), (248, 346), (360, 346)])
    d.arrow("app r:0.4", "pe l:0.4")
    d.arrow("pe r", "kv l", via=[(497, 283), (497, 255)])
    d.arrow("pe r", "acr l", via=[(497, 283), (497, 325)])
    d.arrow("app r:0.8", "law l", via=[(248, 300.4), (248, 346), (497, 346), (497, 395)])
    d.arrow("law b", "sen t")
    return d


def azure_environments():
    d = Diagram("azure-environments", "Keep testing and production apart", 760, 336)
    d.node("mg", 250, 8, 260, 52, "management-group", "Your management group", "Azure Policy applies to both")
    for k, x, head, style in (("t", 8, "Test subscription", "warn"), ("p", 392, "Production subscription", "good")):
        d.zone(k, x, 100, 360, 228, head, "subscription", "soft")
        test = k == "t"
        d.node(k + "1", x + 14, 136, 332, 52, "key-vault", "Its own Key Vault and keys", "Test authority's certificate" if test else "Your real authority's certificate", style)
        d.node(k + "2", x + 14, 200, 332, 52, "entra-id", "Its own app registration and groups", "Test accounts" if test else "Real staff, with Conditional Access")
        d.node(k + "3", x + 14, 264, 332, 52, "devices", "Its own computers", "Trust the test certificate only" if test else "Never trust the test certificate")
        d.arrow("mg l" if test else "mg r", f"{k} t", via=[(188 if test else 572, 34)])
    return d


def entra_setup():
    d = Diagram("entra-setup", "How Entra ID groups become Brigalow roles", 760, 262)
    d.zone("e", 8, 8, 470, 246, "Microsoft Entra ID", "entra-id")
    d.node("u", 22, 98, 130, 56, "users", "Your staff", "", "orange")
    for i, (g, r, body) in enumerate((("brigalow-submitters", "Submitter", "Uploads scripts"), ("brigalow-approvers", "Approver", "Reviews other people's"), ("brigalow-admins", "Administrator", "Manages people"), ("brigalow-custodians", "Key custodian", "Manages keys"))):
        y = 40 + i * 53
        d.node(f"g{i}", 220, y, 240, 44, "groups", g, "", size=11.5)
        d.box(f"r{i}", 530, y, 222, 44, r, body, "dark" if i == 3 else "plain", 11.5)
        d.arrow("u r", f"g{i} l", via=[(186, 126), (186, y + 22)])
        d.arrow(f"g{i} r", f"r{i} l")
    d.label(530, 28, "Roles in Brigalow", 12, True, INK)
    return d


def windows_setup():
    d = Diagram("windows-setup", "Getting your certificate onto computers", 760, 214)
    d.box("ca", 8, 30, 170, 76, "Your certificate authority", "Root and signing certificates. Public parts only", "orange")
    d.node("in", 236, 30, 180, 76, "intune", "Microsoft Intune", "Or Group Policy")
    d.node("dv", 474, 30, 278, 76, "devices", "Windows computers", "Trust the certificates, AllSigned, App Control policy", "good")
    d.arrow("ca r", "in l")
    d.arrow("in r", "dv l")
    d.box("sc", 236, 142, 180, 60, "Signed scripts", "From Brigalow, shared as you do now", "plain")
    d.arrow("sc r", "dv b", via=[(613, 172)])
    d.label(8, 160, "Computers never contact Brigalow. They check the signature by themselves.", 11.5, room=200)
    return d


def data_model():
    d = Diagram("data-model", "The main records and how they connect", 760, 420)
    def t(k, x, y, head, body, style="plain", w=168, h=76):
        d.box(k, x, y, w, h, head, body, style)
    t("org", 296, 8, "organisations", "Every other record belongs to one", "dark", h=56)
    t("proj", 296, 100, "projects", "A name for a set of keys and policies")
    t("key", 40, 100, "signing_keys", "Purpose, state, certificate chain. Never a private key")
    t("pol", 40, 212, "policies", "Can't be edited. Key, who may ask, who must approve")
    t("intake", 296, 212, "script_intakes", "The upload, scan report and verdict. script_readings has what was read in a program", "orange")
    t("req", 296, 324, "sign_requests", "The state of each signature and the result", "orange")
    t("dec", 40, 324, "approval_decisions", "Who, when, yes or no, and why. Add only")
    t("aud", 552, 212, "audit_entries", "Everything that happened, chained. Add only", "cyan")
    t("feed", 552, 324, "event_feeds", "The last entry each SIEM accepted", "cyan")
    t("ppl", 552, 100, "people and access", "Names to show, and roles given in Brigalow")
    d.arrow("org b", "proj t")
    d.arrow("proj l", "key r")
    d.arrow("key b", "pol t", "used by")
    d.arrow("proj b", "intake t")
    d.arrow("intake b", "req t", "same ID")
    d.arrow("pol r", "req l:0.3", via=[(252, 250), (252, 346.8)], text="decides", at=(252, 292), room=60)
    d.arrow("req l:0.65", "dec r:0.65")
    d.arrow("org r", "ppl t", via=[(636, 36)])
    d.arrow("intake r", "aud l", "each step", room=60)
    d.arrow("req r:0.3", "aud b:0.25", via=[(508, 346.8), (508, 306), (594, 306)])
    d.arrow("aud b:0.6", "feed t:0.6")
    return d


def states():
    d = Diagram("states", "Every state a file can be in", 760, 336)
    def s(k, x, y, head, body, style="plain", w=128, h=58):
        d.box(k, x, y, w, h, head, body, style)
    s("up", 8, 132, "Uploaded", "", "dark", 92)
    s("chk", 140, 132, "Checking", "Scan, rules, sandbox", "cyan")
    s("rev", 322, 132, "Needs review", "Macros and programs always do", "warn")
    s("sig", 504, 132, "Signing", "HSM, timestamp", "cyan", 110)
    s("ok", 652, 132, "Signed", "Ready", "good", 100)
    s("blk", 140, 12, "Blocked", "Can't be overridden", "bad")
    s("rej", 322, 12, "Rejected", "With a reason", "bad")
    s("fail", 322, 264, "Couldn't finish", "A fault, not the file", "bad", 292)
    s("exp", 504, 12, "Not reviewed", "Nobody decided in time", "bad", 150)
    d.arrow("up r", "chk l")
    d.arrow("chk r", "rev l", "medium", at=(295, 151), colour=AMBER)
    d.arrow("rev r", "sig l", "yes", at=(477, 151), colour=GREEN)
    d.arrow("sig r", "ok l", colour=GREEN)
    d.arrow("chk t", "blk b", "high", colour=RED)
    d.arrow("rev t", "rej b", "no", colour=RED)
    d.arrow("rev t:0.85", "exp b", "too late", via=[(430.8, 100), (579, 100)], colour=RED, at=(500, 100))
    d.arrow("chk b:0.7", "sig b", "harmless script", via=[(229.6, 222), (559, 222)], colour=GREEN, at=(395, 222), room=110)
    d.arrow("chk b:0.3", "fail l", via=[(178.4, 293)], colour=RED)
    d.arrow("sig r:0.9", "fail r", via=[(633, 184), (633, 293)], colour=RED)
    return d


def signin():
    people = (("p", "Person", "orange"), ("b", "Brigalow", "dark"), ("e", "Entra ID", "cyan"))
    steps = (("open", "p", 0, "Opens the site", "", "plain"), ("send", "b", 0, "Starts sign-in", "Single-use code", "plain"), ("mfa", "e", 1, "Checks who they are", "Password, MFA, your rules", "plain"),
             ("tok", "b", 2, "Checks the answer", "Signature, issuer, audience, time", "plain"), ("role", "b", 3, "Works out roles", "Groups, plus roles given here", "dark"),
             ("in", "p", 3, "Is signed in", "If they have a role. Up to one hour", "good"), ("wait", "p", 4, "Sees “You don't have access yet”", "", "warn"), ("lst", "b", 4, "Lists them as waiting", "They have no role yet", "plain"))
    links = [("open", "send"), ("send", "mfa"), ("mfa", "tok"), ("tok", "role"), ("role", "in", "", GREEN), ("role", "lst"), ("lst", "wait")]
    return lanes("signin", "Signing in", people, steps, links, row=90)


def audit_chain():
    d = Diagram("audit-chain", "The audit log and its copies", 760, 330)
    d.box("db", 6, 6, 748, 142, "Audit log in the database. Brigalow can add entries, but can't change or delete them", style="soft", top=True, align="left", round=8)
    for i, (n, a) in enumerate((("Entry 41", "script.uploaded"), ("Entry 42", "script.scanned"), ("Entry 43", "approval.decided"), ("Entry 44", "request.signed"))):
        x = 22 + i * 184
        d.box(f"e{i}", x, 38, 158, 96, n, f"{a}\nits own hash\nhash of the one before", "plain")
        if i:
            d.arrow(f"e{i} l:0.8", f"e{i - 1} r:0.8", colour=ORANGE)
    for k, x, head, body, style in (("siem", 6, "Your SIEM", "Gets every entry in order. Brigalow only moves on when it accepts one", "cyan"),
                                    ("exp", 262, "Evidence download", "The whole log. Anyone can check it with brig audit verify", "cyan"),
                                    ("cp", 518, "Signed checkpoint", "An HSM signs the latest hash. Keep it somewhere else", "dark")):
        d.box(k, x, 212, 236, 72, head, body, style)
    d.arrow("db b:0.158", "siem t")
    d.arrow("db b:0.5", "exp t")
    d.arrow("db b:0.842", "cp t")
    d.label(6, 312, "An edited or missing entry breaks the chain. A checkpoint or the SIEM's copy also shows if entries are missing from the end.", 11.5, room=748)
    return d


def mail_flow():
    d = Diagram("mail-flow", "How a reviewer hears about a script", 760, 250)
    d.node("app", 8, 20, 176, 66, "container-app", "Brigalow", "Works out who needs to know", "dark")
    d.node("id", 234, 20, 176, 66, "managed-identity", "Managed identity", "Signs in without a password", size=11.5)
    d.box("graph", 460, 20, 130, 66, "Microsoft Graph", "Sends from one mailbox only", "cyan", 11.5)
    d.node("rev", 640, 20, 112, 66, "users", "Reviewer", "Gets an email", "orange", 11.5)
    for a, b in (("app", "id"), ("id", "graph"), ("graph", "rev")):
        d.arrow(f"{a} r", f"{b} l")
    d.node("ent", 460, 160, 130, 66, "entra-id", "Entra ID", "Signs them in", size=11.5)
    d.box("page", 234, 160, 176, 66, "The script's page", "They read it, then approve or reject", "good", 11.5)
    d.arrow("rev b", "ent r", "opens the link", via=[(696, 193)], at=(696, 130), room=90)
    d.arrow("ent l", "page r")
    d.arrow("page l", "app b", "decision", via=[(96, 193)], at=(165, 193))
    d.label(8, 240, "The email can't approve anything by itself.", 11.5, True, INK)
    return d


def threat_flow():
    d = Diagram("threat-flow", "How threat lists are used", 760, 290)
    d.box("feed", 8, 14, 170, 70, "Threat feeds", "TAXII 2.1, from organisations you choose", "cyan")
    d.box("list", 236, 14, 190, 70, "Brigalow's copy", "Updated every hour. Withdrawn entries are removed", "plain")
    d.arrow("feed r", "list l", "HTTPS", room=50)
    d.box("up", 8, 134, 170, 62, "New script", "Its fingerprint, domains, addresses and links", "orange")
    d.box("cmp", 236, 134, 190, 62, "Compare", "Before anything is signed", "dark")
    d.box("blk", 500, 112, 252, 44, "On a list", "Blocked, or sent to a reviewer", "bad")
    d.box("ok", 500, 172, 252, 44, "Not on a list", "The other checks decide", "good")
    d.arrow("up r", "cmp l")
    d.arrow("list b", "cmp t")
    d.arrow("cmp r:0.3", "blk l", via=[(463, 152.6), (463, 134)], colour=RED)
    d.arrow("cmp r:0.7", "ok l", via=[(463, 177.4), (463, 194)], colour=GREEN)
    d.box("old", 8, 226, 170, 56, "Signed scripts", "What each one mentions", "orange")
    d.box("again", 236, 226, 190, 56, "Compare again", "Whenever a list changes", "dark")
    d.box("late", 500, 234, 252, 48, "Listed since", "Downloads stop, and administrators are told", "bad")
    d.arrow("old r", "again l")
    d.arrow("again r", "late l", via=[(463, 254), (463, 258)], colour=RED)
    return d


def scan():
    people = (("b", "Brigalow", "dark"), ("m", "Malware scan", "cyan"), ("c", "Code check", "cyan"), ("s", "Sandbox run", "cyan"))
    steps = (("st", "b", 0, "Starts a new container", "One per upload", "plain"), ("av", "m", 1, "ClamAV reads the file", "", "plain"), ("ast", "c", 1, "Rules read the code", "It isn't run here", "plain"),
             ("run", "s", 2, "Runs it, unless it's already blocked", "No network", "plain"), ("obs", "s", 3, "Records what it did", "Programs, files, network", "plain"),
             ("ver", "b", 3, "Applies the rules", "Missing evidence never passes", "dark"), ("del", "b", 4, "Deletes the container", "", "plain"))
    links = [("st", "av"), ("av", "ast"), ("ast", "run"), ("run", "obs"), ("obs", "ver"), ("ver", "del")]
    return lanes("scan", "How a script is checked", people, steps, links, row=94)


def boundaries():
    d = Diagram("boundaries", "Trust boundaries", 760, 404)
    def zone(k, x, y, w, h, head, style="soft"):
        d.box(k, x, y, w, h, head, style=style, top=True, align="left", round=8, dash=True)
    zone("z1", 8, 8, 200, 180, "Your people's computers")
    zone("z2", 8, 212, 200, 184, "Build machines")
    zone("z3", 268, 8, 224, 388, "Brigalow")
    zone("z4", 552, 8, 200, 388, "Services it uses")
    d.box("br", 22, 44, 172, 56, "Browser", "Signed-in person", "orange")
    d.box("win", 22, 114, 172, 60, "Windows", "Checks signatures for itself", "orange")
    d.box("ci", 22, 250, 172, 60, "Pipeline", "Short-lived identity", "orange")
    d.box("cli", 22, 324, 172, 56, "brig", "Sends a fingerprint", "orange")
    d.box("app", 282, 120, 196, 96, "Server", "Checks every request again. Trusts nothing sent to it", "dark")
    d.box("op", 282, 312, 196, 68, "Operator tools", "Separate login. Never used by the website", "plain")
    for k, y, head, body, style in (("sb", 40, "Sandbox", "Assumed hostile", "bad"), ("kv", 126, "HSM", "Holds the keys", "cyan"), ("db", 212, "Database", "Limited login", "cyan"), ("ex", 298, "Timestamps, SIEM, email, threat feeds, gates", "Answers are checked", "warn")):
        d.box(k, 566, y, 172, 66, head, body, style)
    d.arrow("br r", "app l:0.25", "B2", via=[(238, 72), (238, 144)], at=(238, 108))
    d.arrow("ci r", "app l:0.75", "B1", via=[(238, 280), (238, 192)], at=(238, 236))
    d.arrow("cli r", "app l:0.75", via=[(238, 352), (238, 192)])
    d.arrow("app r:0.2", "sb l", "B7", via=[(522, 139.2), (522, 73)], at=(522, 104))
    d.arrow("app r:0.4", "kv l", "B3", at=(522, 158.7))
    d.arrow("app r:0.7", "db l", "B4", via=[(522, 187.2), (522, 245)], at=(522, 216))
    d.arrow("app r:0.9", "ex l", "B5", via=[(505, 206.4), (505, 331)], at=(505, 288))
    d.arrow("op t", "app b", "B6")
    return d


def deploy_stages():
    d = Diagram("deploy-stages", "Deployment, start to finish", 760, 232)
    items = (("Names", "Section 5.1", "plain"), ("Azure resources", "Section 5.2", "plain"), ("Images", "Section 5.3", "plain"), ("Signing keys", "Section 6.1", "dark"), ("Entra ID", "Section 6.2", "plain"),
             ("Protect sign-in", "Section 7", "plain"), ("Start Brigalow", "Section 8", "plain"), ("Certificate and policies", "Section 9", "orange"), ("Check it works", "Section 10", "plain"), ("Finish", "Section 12", "good"))
    for i, (head, body, style) in enumerate(items):
        row, col = divmod(i, 5)
        d.box(f"s{i}", 8 + col * 152, 14 + row * 118, 134, 78, head, body, style)
    for i in range(9):
        if i == 4:
            d.arrow("s4 b", "s5 t", via=[(683, 112), (75, 112)])
        else:
            d.arrow(f"s{i} r", f"s{i + 1} l")
    return d


def rollout():
    d = Diagram("rollout", "Turning on enforcement safely", 760, 200)
    items = (("1. Trust", "Send out the root and signing certificates", "plain"), ("2. Sign", "Sign the scripts you already use", "plain"), ("3. Watch", "App Control in audit mode", "cyan"), ("4. Pilot", "AllSigned and App Control for a few computers", "warn"), ("5. Everyone", "Widen in groups", "good"))
    for i, (head, body, style) in enumerate(items):
        d.box(f"s{i}", 8 + i * 152, 14, 134, 88, head, body, style)
        if i:
            d.arrow(f"s{i - 1} r", f"s{i} l")
    d.arrow("s3 b", "s2 b", "fix problems", via=[(531, 142), (379, 142)], colour=RED)
    d.label(8, 186, "Move on only when nothing that people need has been stopped.", 11.5, True, INK)
    return d


def key_life():
    d = Diagram("key-life", "The life of a signing key", 760, 214)
    items = (("Not active yet", "Made in the HSM. Can't sign yet", "plain"), ("Ready to activate", "Your authority has issued a certificate", "plain"), ("Active", "Can sign", "good"), ("Disabled", "Stops at once. Can't be turned back on", "bad"), ("Retired", "Closed, for your records", "soft"))
    for i, (head, body, style) in enumerate(items):
        d.box(f"s{i}", 8 + i * 152, 60, 134, 82, head, body, style)
        if i:
            d.arrow(f"s{i - 1} r", f"s{i} l")
    d.label(8, 26, "A new certificate means a new key. Brigalow never puts a second certificate on a key that is in use.", 11.5, True, INK, room=744)
    d.label(8, 176, "Disabling a key stops new signatures, and stops people downloading files it signed. Copies already on computers keep working until you remove trust.", 11.5, room=744)
    return d


def guide(name, title, people, steps, links, row=84):
    def make():
        d = lanes(name, title, people, steps, links, row=row)
        if name in ("guide-review", "guide-macros", "guide-programs"):
            x, y, w, h, _ = d.boxes["ad"]
            sx, sy, sw, sh, _ = d.boxes["sg"]
            d.arrow("sg r", "ad b", via=[(x + w / 2, sy + sh / 2)], colour=GREEN)
        return d
    return make


A, B, R = ("a", "Author", "orange"), ("b", "Brigalow", "dark"), ("r", "Reviewer", "orange")
GUIDES = [
    guide("guide-sign", "Getting a script signed", (A, B), (("p", "a", 0, "Finish and save the script", "", "plain"), ("u", "a", 1, "Upload it", "Scripts page", "plain"), ("c", "b", 1, "Checks it", "A few minutes", "dark"), ("s", "b", 2, "Shows the result", "", "plain"), ("d", "a", 3, "Download the signed copy", "", "good"), ("r", "a", 4, "Share only that copy", "", "good")),
          [("p", "u"), ("u", "c"), ("c", "s"), ("s", "d", "signed", GREEN), ("d", "r")]),
    guide("guide-fix", "Fixing a script that wasn't signed", (A, R, B), (("o", "a", 0, "Open the script", "", "plain"), ("w", "a", 1, "Read why", "The red box", "bad"), ("q", "r", 2, "Ask, if it isn't clear", "", "plain"), ("e", "a", 3, "Fix your original", "Not the signed copy", "plain"), ("g", "a", 4, "Upload it again", "", "good"), ("n", "b", 4, "Checks it from the start", "", "dark")),
          [("o", "w"), ("w", "q", "rejected"), ("w", "e", "blocked"), ("q", "e"), ("e", "g"), ("g", "n")]),
    guide("guide-review", "Reviewing a script", (A, R, B), (("o", "r", 0, "Open Approvals", "", "plain"), ("f", "r", 1, "Read the findings", "", "plain"), ("s", "r", 2, "Read all the source", "", "plain"), ("y", "r", 3, "Approve or reject", "", "warn"), ("rs", "a", 3, "Rejected", "Reads your reason", "bad"), ("sg", "b", 3, "Approved", "Signs it", "dark"), ("ad", "a", 4, "Downloads it", "", "good")),
          [("o", "f"), ("f", "s"), ("s", "y"), ("y", "sg", "", GREEN), ("y", "rs", "", RED)]),
    guide("guide-macros", "Getting Office macros signed", (A, R, B), (("p", "a", 0, "Save as .docm, .xlsm or .pptm", "", "plain"), ("u", "a", 1, "Upload it", "Scripts page", "plain"), ("c", "b", 1, "Scans it, finds the risks", "Never runs it", "dark"), ("no", "a", 2, "Blocked", "Told how to fix it", "bad"), ("s", "r", 2, "Reads every macro", "Always a person", "warn"), ("rs", "a", 3, "Rejected", "Told the reason", "bad"), ("sg", "b", 3, "Approved", "Signs what was read", "dark"), ("ad", "a", 4, "Downloads the signed copy", "", "good")),
          [("p", "u"), ("u", "c"), ("c", "no", "", RED), ("c", "s"), ("s", "sg", "", GREEN), ("s", "rs", "", RED)]),
    guide("guide-programs", "Getting a program or installer signed", (A, R, B), (("p", "a", 0, "Find out where it came from", "", "plain"), ("u", "a", 1, "Upload it, and say so", "Scripts page", "plain"), ("c", "b", 1, "Scans it, lists what it does", "Never runs it", "dark"), ("no", "a", 2, "Blocked", "Told why", "bad"), ("s", "r", 2, "Checks the maker, tries it", "Always a person", "warn"), ("rs", "a", 3, "Rejected", "Told the reason", "bad"), ("sg", "b", 3, "Approved", "Signs the whole file", "dark"), ("ad", "a", 4, "Downloads the signed copy", "", "good")),
          [("p", "u"), ("u", "c"), ("c", "no", "", RED), ("c", "s"), ("s", "sg", "", GREEN), ("s", "rs", "", RED)]),
    guide("guide-people", "Giving someone access", (("n", "New person", "orange"), ("d", "Admin", "orange"), B), (("s", "n", 0, "Signs in once", "", "plain"), ("w", "b", 0, "Lists them as waiting", "", "dark"), ("u", "d", 1, "Opens Users", "", "plain"), ("g", "d", 2, "Ticks their roles", "", "plain"), ("v", "d", 3, "Saves", "", "good"), ("r", "b", 3, "Records it and signs them out", "", "dark"), ("a", "n", 4, "Signs in again", "Has the roles", "good")),
          [("s", "w"), ("w", "u"), ("u", "g"), ("g", "v"), ("v", "r"), ("v", "a")]),
    guide("guide-audit", "Giving an assessor evidence", (("d", "Admin or auditor", "orange"), ("o", "Security team", "orange"), ("x", "Assessor", "cyan")), (("o1", "d", 0, "Open Audit log", "", "plain"), ("e", "d", 1, "Download as evidence", "", "plain"), ("c", "o", 1, "Looks up the last entry", "In the SIEM", "plain"), ("s", "d", 2, "Send them together", "", "plain"), ("v", "x", 3, "Runs brig audit verify", "", "dark"), ("k", "x", 4, "Compares the last entry", "", "good")),
          [("o1", "e"), ("e", "s"), ("c", "s"), ("s", "v"), ("v", "k")]),
    guide("guide-siem", "How an entry reaches your SIEM", (B, ("s", "SIEM", "cyan"), ("t", "Security team", "orange")), (("w", "b", 0, "Records what happened", "", "plain"), ("p", "b", 1, "Sends it", "In order", "dark"), ("r", "b", 2, "Not accepted", "Tries again later", "warn"), ("a", "s", 2, "Accepts it, or not", "", "plain"), ("n", "b", 3, "Accepted", "Remembers its place", "good"), ("q", "t", 3, "Searches and gets alerts", "", "good")),
          [("w", "p"), ("p", "a"), ("a", "n", "", GREEN), ("a", "r", "", AMBER), ("r", "p", "", AMBER), ("a", "q")]),
    guide("guide-windows", "Running a signed script", (("u", "You", "orange"), ("w", "Windows", "cyan"), ("i", "IT team", "orange")), (("d", "u", 0, "Download the signed copy", "", "plain"), ("c", "u", 1, "Check its signature", "", "plain"), ("s", "w", 2, "Shows a status", "", "plain"), ("r", "u", 3, "Run it", "Valid", "good"), ("n", "u", 4, "Download it again", "HashMismatch or NotSigned", "warn"), ("h", "i", 3, "Set up trust", "UnknownError", "warn")),
          [("d", "c"), ("c", "s"), ("s", "r", "", GREEN), ("s", "h", "", AMBER), ("s", "n", "", AMBER)]),
]
ALL = [sign_parts, sign_make, macro_parts, sign_check, sign_trust, sign_expiry, journey, context, components, azure, azure_network, azure_identity, azure_logging, azure_production, azure_environments, entra_setup, windows_setup, data_model, states, signin, audit_chain, mail_flow, threat_flow, scan, boundaries, deploy_stages, rollout, key_life, *GUIDES]
