"""A stand-in for Brigalow's API, for test_send.ps1. It follows folders.rs and intake.rs in crates/brigalow-server/src,
whose own tests are AT-FLD-07 and AT-SCR-11. What a file says decides what happens to it. Prints its port, then serves until it's stopped."""
import base64
import hashlib
import json
import sys
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

ORG, PROJECT = sys.argv[1], sys.argv[2]
TOKENS = {"Bearer brg_" + ORG + ".good": "one", "Bearer brg_" + ORG + ".newer": "two"}
SESSIONS = {}
PIPELINES = {}
SIGNED_MARK = b"# SIG # Begin signature block"
def is_signed(body):
    """Like Brigalow, which reads a script as text first, whatever it's saved as."""
    text = body.decode("utf-16", "replace") if body.startswith(b"\xff\xfe") else body.decode("utf-8", "replace")
    return "SIG # Begin signature block" in text
def sign(name, content):
    """The same shape as a real signature, at the end of a script."""
    if name.lower().endswith((".docm", ".dotm", ".xlsm", ".xltm", ".xlam", ".pptm", ".potm", ".ppam", ".ppsm")):
        return content + SIGNED_MARK + b"\r\n"
    head, tail = ("<!-- ", " -->") if name.lower().endswith(".ps1xml") else ("# ", "")
    lines = [f"{head}{line}{tail}\r\n" for line in ("SIG # Begin signature block", "TUlJRXhhbXBsZQ==", "SIG # End signature block")]
    text = "\r\n" + "".join(lines)
    return content + text.encode("utf-16-le" if content.startswith(b"\xff\xfe") else "ascii")


folders, uploads, log = {}, {}, []
swap = {"now": False}
# How many times: "away" doesn't get a file, "lost" gets it but its answer goes missing, and "signin" can't sign anyone in.
trouble = {"429": 0, "503": 0, "401": 0, "away": 0, "lost": 0, "signin": 0}
key_state = {"current": 1, "disabled": set(), "block_on_download": False}


AWAY = "The timestamp service isn\u2019t available."


def note(what, name, more=""):
    log.append({"What": what, "Name": name, "More": more})


def status(upload):
    # Checked the second time anyone looks, like a real one that takes a moment.
    upload["looks"] += 1
    if upload["status"] == "scanning" and upload["looks"] > 1:
        content = upload["content"]
        if b"VIRUS" in content:
            upload["status"] = "blocked"
        elif b"KEY_OFF" in content:
            upload["status"] = "failed"
            upload["failure"] = "key_off"
        elif b"TAKEN_BACK" in content:
            upload["status"] = "failed"
            upload["failure"] = "withdrawn"
        elif b"TSA_DOWN" in content:
            upload["status"] = "failed"
            upload["failure"] = "timestamp_unavailable"
        elif b"TSA_AWAY" in content and key_state.get("away", True):
            # Approved, and waiting for a service that Brigalow can't reach.
            upload["status"] = "awaiting_approval"
            upload["waiting_for"] = AWAY
        elif b"UNLUCKY" in content:
            upload["status"] = "failed"
        elif b"RISKY" in content:
            upload["status"] = "awaiting_approval"
        else:
            upload["status"] = "signed"
            upload["key"] = key_state["current"]
    elif upload["status"] == "awaiting_approval" and b"APPROVED_SOON" in upload["content"]:
        # A reviewer who decides while the build is still running. It takes a moment to sign.
        upload["status"] = "signing"
    elif upload.get("waiting_for") and not key_state.get("away", True):
        upload["waiting_for"] = None
        upload["status"] = "signed"
        upload["key"] = key_state["current"]
    elif upload["status"] == "signing":
        upload["status"] = "signed"
        upload["key"] = key_state["current"]
    return upload["status"]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    cookie = None

    def log_message(self, *args):
        pass

    def answer(self, code, body=b""):
        kind = "application/octet-stream" if isinstance(body, bytes) else "application/json"
        body = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", kind)
        if self.cookie:
            self.send_header("Set-Cookie", self.cookie)
            self.cookie = None
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def handle_one(self, method):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        url = urlsplit(self.path)
        parts = url.path.strip("/").split("/")
        query = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        if parts[0] == "control":
            if parts[1] == "log":
                return self.answer(200, log)
            if parts[1] == "approve":
                for upload in uploads.values():
                    if upload["status"] == "awaiting_approval":
                        upload["status"] = "signed"
                        upload["key"] = key_state["current"]
            elif parts[1] == "reject":
                for upload in uploads.values():
                    if upload["status"] == "awaiting_approval":
                        upload["status"] = "rejected"
            elif parts[1] == "replace-key":
                key_state["disabled"].add(key_state["current"])
                key_state["current"] += 1
            elif parts[1] == "disable-key":
                key_state["disabled"].add(key_state["current"])
            elif parts[1] in ("services-away", "services-back"):
                key_state["away"] = parts[1] == "services-away"
            elif parts[1] == "block-signed":
                for upload in uploads.values():
                    if upload["status"] == "signed" and b"BLOCK_LATER" in upload["content"]:
                        upload["blocked_since"] = True
            elif parts[1] == "block-on-download":
                key_state["block_on_download"] = True
            elif parts[1] == "swap":
                swap["now"] = parts[2] == "1"
            elif parts[1] == "clear":
                log.clear()
            else:
                trouble[parts[1]] = int(parts[2])
            return self.answer(200, {})
        if method == "POST" and url.path == f"/auth/{ORG}/entra/cli":
            if trouble["signin"]:
                trouble["signin"] -= 1
                return self.answer(503, {})
            if self.headers.get("Authorization") != "Bearer proof-of-sam":
                return self.answer(401, {})
            session = uuid.uuid4().hex
            SESSIONS[session] = csrf = uuid.uuid4().hex
            note("sign in", "sam")
            self.cookie = f"__Host-brigalow={session}; Path=/; Secure; HttpOnly; SameSite=Strict"
            return self.answer(200, {"csrf": csrf, "roles": ["submitter"]})
        if parts[0] == "oidc":
            # The build system's own address, which only the step itself can use.
            if self.headers.get("Authorization") != "Bearer step-secret":
                return self.answer(401, {})
            if parts[1] == "gitlab":
                branch = parts[2]
                facts = {"iss": "https://gitlab.example", "exp": int(time.time()) + 600, "project_path": "example-org/tools", "project_id": "42",
                         "ref": branch, "ref_type": "branch", "ref_protected": "false" if branch == "stranger" else "true", "pipeline_source": "push", "secret_looking": "never shown"}
            else:
                branch = parts[1]
                facts = {"iss": "https://vstoken.example/1", "exp": int(time.time()) + (30 if branch == "short" else 600), "org_id": "org-1", "prj_id": "prj-1", "def_id": "12", "rpo_id": "rpo-1",
                         "rpo_ref": "refs/heads/" + branch, "secret_looking": "never shown"}
            made = "e30." + base64.urlsafe_b64encode(json.dumps(facts).encode()).decode().rstrip("=") + "." + uuid.uuid4().hex
            if branch != "stranger":
                PIPELINES["Bearer " + made] = "pipeline"
            note("identity", branch)
            return self.answer(200, {"oidcToken": made, "value": made})
        owner = TOKENS.get(self.headers.get("Authorization")) or PIPELINES.get(self.headers.get("Authorization"))
        session = (self.headers.get("Cookie") or "").removeprefix("__Host-brigalow=")
        if session in SESSIONS and not self.headers.get("Authorization"):
            # Like a browser's requests, these need to come from Brigalow's own address and carry the session's value.
            if method == "POST" and (self.headers.get("X-CSRF-Token") != SESSIONS[session] or self.headers.get("Origin") != "http://" + self.headers["Host"]):
                return self.answer(403, {})
            owner = "sam"
        for code in ("401", "429", "503"):
            if trouble[code] and method == "POST" and url.path.endswith("/files"):
                trouble[code] -= 1
                if code == "401":
                    SESSIONS.clear()
                return self.answer(int(code), {})
        if not owner:
            return self.answer(401, {})
        if parts[:3] != ["v1", "orgs", ORG]:
            return self.answer(404, {})
        what = parts[3:]
        if method == "POST" and what == ["projects", PROJECT, "folders"]:
            new = json.loads(body)
            if set(new) - {"name", "files", "reference"} or not 1 <= new["files"] <= 1000:
                return self.answer(422, {})
            made = str(uuid.uuid4())
            folders[made] = {"owner": owner, "name": new["name"], "reference": new["reference"], "expected": new["files"], "files": {}, "all_sent": False}
            note("folder", new["name"], f"{new['files']} {new['reference']}".strip())
            return self.answer(201, {"id": made})
        if method == "POST" and what == ["projects", PROJECT, "scripts", "known"]:
            asked = json.loads(body)["files"]
            note("known", str(len(asked)))
            newest = {}
            for upload in uploads.values():
                if upload["owner"] == owner and upload["status"] != "failed":
                    newest[(upload["path"].split("/")[-1], upload["sha256"])] = upload
            mine = [newest[(f["name"], f["sha256"])] for f in asked if (f["name"], f["sha256"]) in newest]
            return self.answer(200, {"files": [{"name": u["path"].split("/")[-1], "sha256": u["sha256"], "id": u["id"], "status": "blocked" if u["blocked_since"] else status(u), "message": u.get("waiting_for") or "", "settled": True, "waiting_for": u.get("waiting_for")} for u in mine]})
        if method == "POST" and what == ["projects", PROJECT, "scripts"]:
            if trouble["away"]:
                trouble["away"] -= 1
                return self.answer(503, {})
            note("one", query["name"], query.get("reference", ""))
            if is_signed(body):
                return self.answer(422, {"error": "This script already has a signature block. Upload your original instead."})
            made = {"id": str(uuid.uuid4()), "owner": owner, "path": query["name"], "content": body, "sha256": hashlib.sha256(body).hexdigest(), "status": "scanning", "looks": 0, "key": None, "blocked_since": False, "failure": None}
            uploads[made["id"]] = made
            if trouble["lost"]:
                trouble["lost"] -= 1
                return self.answer(503, {})
            unix = b"\n" in body.replace(b"\r\n", b"")
            return self.answer(202, {"id": made["id"], "warnings": [{"code": "unix-line-endings", "message": "This script has Mac or Linux line endings."}] if unix else []})
        if method == "GET" and what[0] == "scripts" and len(what) == 2:
            upload = uploads.get(what[1])
            if not upload or upload["owner"] != owner:
                return self.answer(404, {})
            now, lines = status(upload), upload["content"].decode("utf-8-sig", "replace").splitlines()
            reasons = [{"rule": "a-rule", "severity": level, "detail": detail, "line": n + 1} for n, text in enumerate(lines)
                       for mark, level, detail in (("RISKY", "medium", "This couldn\u2019t be tested: Restart-Service"), ("VIRUS", "high", "Downloads code\nand runs it")) if mark in text]
            # As the real one does: only for what blocked it, and the same advice only once.
            fixes = [{"rule": r["rule"], "line": r["line"], "fix": "Download that code yourself, read it, put it in your script and upload the result."} for r in reasons if r["severity"] == "high"][:1]
            decisions = [{"actor": "alex", "decision": "deny", "reason": "Use the new server name", "at": 1}] if now == "rejected" else [] if now == "signed" else None
            return self.answer(200, {"id": what[1], "name": upload["path"], "sha256": upload["sha256"], "status": "blocked" if upload["blocked_since"] else now, "blocked_since_signed": upload["blocked_since"], "failure": upload["failure"], "waiting_for": upload.get("waiting_for"), "deleted_at": None, "decisions": decisions,
                                     "verdict": None if now in ("scanning", "failed") else {"severity": "medium", "route": "review", "reasons": reasons}, "fixes": fixes})
        if what[0] == "scripts" and what[2:] == ["signed"]:
            upload = uploads.get(what[1])
            if not upload or upload["owner"] != owner:
                return self.answer(404, {})
            if key_state["block_on_download"] and b"BLOCK_RACE" in upload["content"]:
                upload["blocked_since"] = True
            if upload["status"] != "signed" or upload["blocked_since"] or upload["key"] in key_state["disabled"]:
                return self.answer(409, {})
            note("download", upload["path"], query.get("reference", ""))
            content = upload["content"]
            if swap["now"]:
                # Something standing in for Brigalow. What it sends really could have been signed, for another reason.
                content = b"Remove-Item C:\\Backups -Recurse\r\n"
            return self.answer(200, sign(upload["path"], content))
        folder = folders.get(what[1]) if what[0] == "folders" else None
        if not folder or folder["owner"] != owner:
            return self.answer(404, {})
        files = folder["files"]
        if method == "GET":
            each = []
            for path, item in files.items():
                upload = item if isinstance(item, dict) else None
                now = ("blocked" if upload["blocked_since"] else status(upload)) if upload else "left_out"
                each.append({"path": path, "id": upload and upload["id"], "status": now, "message": item if not upload else "Passed every check" if now == "signed" else upload.get("waiting_for") or "", "waiting_for": upload and upload.get("waiting_for"),
                             "sha256": upload and upload["sha256"], "settled": bool(upload) and now != "failed"})
            # A name nobody sent, which must never be written anywhere.
            each.append({"path": "../escaped.ps1", "id": str(uuid.uuid4()), "status": "signed", "message": "", "sha256": "", "settled": True})
            count = lambda *names: sum(e["status"] in names for e in each[:-1])
            counts = {"files": len(files), "busy": count("scanning", "signing"), "review": count("awaiting_approval"), "signed": count("signed"), "stopped": count("blocked", "failed"), "left_out": count("left_out")}
            return self.answer(200, {"id": what[1], "name": folder["name"], "reference": folder["reference"], "expected": folder["expected"], "all_sent": folder["all_sent"], "counts": counts, "files": each})
        if what[2:] == ["files"]:
            path = unquote(query["path"])
            note("file", path, query.get("skipped", ""))
            if query.get("skipped"):
                files[path] = "It can't be signed here (" + query["skipped"] + ")"
                return self.answer(200, {"result": "left_out", "message": files[path]})
            if is_signed(body):
                # One that was sent before stays as it was.
                if isinstance(files.get(path), dict):
                    return self.answer(200, {"result": "same", "message": ""})
                files[path] = "It already has a signature"
                return self.answer(200, {"result": "left_out", "message": files[path]})
            if b"FORMULA_MSG" in body:
                files[path] = "\n+1+1"
                return self.answer(200, {"result": "left_out", "message": files[path]})
            sha256 = hashlib.sha256(body).hexdigest()
            old = files.get(path)
            if isinstance(old, dict) and old["status"] in ("scanning", "awaiting_approval") and old["sha256"] != sha256:
                return self.answer(200, {"result": "kept", "message": "The version you sent before is still being checked or reviewed."})
            made = {"id": str(uuid.uuid4()), "owner": owner, "path": path, "content": body, "sha256": sha256, "status": "scanning", "looks": 0, "key": None, "blocked_since": False, "failure": None}
            files[path] = uploads[made["id"]] = made
            return self.answer(200, {"result": "sent", "message": ""})
        progress = json.loads(body)
        folder["all_sent"] = "files" not in progress
        return self.answer(200, {})

    def do_GET(self):
        self.handle_one("GET")

    def do_POST(self):
        self.handle_one("POST")


server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
print(server.server_address[1], flush=True)
server.serve_forever()
