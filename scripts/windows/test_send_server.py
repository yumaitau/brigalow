"""A stand-in for Brigalow's folder API, for test_send.ps1. It follows crates/brigalow-server/src/folders.rs, whose own
tests are AT-FLD-07. What a file says decides what happens to it. Prints its port, then serves until it's stopped."""
import hashlib
import json
import sys
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

ORG, PROJECT = sys.argv[1], sys.argv[2]
TOKENS = {"Bearer brg_" + ORG + ".good": "one", "Bearer brg_" + ORG + ".newer": "two"}
SESSIONS = {}
SIGNED_MARK = b"# SIG # Begin signature block"
folders, uploads, log = {}, {}, []
trouble = {"429": 0, "503": 0, "401": 0}


def note(what, name, more=""):
    log.append({"What": what, "Name": name, "More": more})


def status(upload):
    # Checked the second time anyone looks, like a real one that takes a moment.
    upload["looks"] += 1
    if upload["status"] == "scanning" and upload["looks"] > 1:
        content = upload["content"]
        upload["status"] = "blocked" if b"VIRUS" in content else "failed" if b"UNLUCKY" in content else "awaiting_approval" if b"RISKY" in content else "signed"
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
            elif parts[1] == "clear":
                log.clear()
            else:
                trouble[parts[1]] = int(parts[2])
            return self.answer(200, {})
        if method == "POST" and url.path == f"/auth/{ORG}/entra/cli":
            if self.headers.get("Authorization") != "Bearer proof-of-sam":
                return self.answer(401, {})
            session = uuid.uuid4().hex
            SESSIONS[session] = csrf = uuid.uuid4().hex
            note("sign in", "sam")
            self.cookie = f"__Host-brigalow={session}; Path=/; Secure; HttpOnly; SameSite=Strict"
            return self.answer(200, {"csrf": csrf, "roles": ["submitter"]})
        owner = TOKENS.get(self.headers.get("Authorization"))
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
        if what[0] == "scripts" and what[2:] == ["signed"]:
            upload = uploads.get(what[1])
            if not upload or upload["owner"] != owner:
                return self.answer(404, {})
            if upload["status"] != "signed":
                return self.answer(409, {})
            note("download", upload["path"])
            return self.answer(200, upload["content"] + SIGNED_MARK + b"\r\n")
        folder = folders.get(what[1]) if what[0] == "folders" else None
        if not folder or folder["owner"] != owner:
            return self.answer(404, {})
        files = folder["files"]
        if method == "GET":
            each = []
            for path, item in files.items():
                upload = item if isinstance(item, dict) else None
                now = status(upload) if upload else "left_out"
                each.append({"path": path, "id": upload and upload["id"], "status": now, "message": "" if upload else item,
                             "sha256": upload and upload["sha256"], "settled": bool(upload) and now != "failed"})
            # A name nobody sent, which must never be written anywhere.
            each.append({"path": "../escaped.ps1", "id": str(uuid.uuid4()), "status": "signed", "message": "", "sha256": "", "settled": True})
            count = lambda *names: sum(e["status"] in names for e in each[:-1])
            counts = {"files": len(files), "busy": count("scanning"), "review": count("awaiting_approval"), "signed": count("signed"), "stopped": count("blocked", "failed"), "left_out": count("left_out")}
            return self.answer(200, {"id": what[1], "name": folder["name"], "reference": folder["reference"], "expected": folder["expected"], "all_sent": folder["all_sent"], "counts": counts, "files": each})
        if what[2:] == ["files"]:
            path = unquote(query["path"])
            note("file", path, query.get("skipped", ""))
            if query.get("skipped"):
                files[path] = "It can't be signed here (" + query["skipped"] + ")"
                return self.answer(200, {"result": "left_out", "message": files[path]})
            if SIGNED_MARK in body:
                files[path] = "It already has a signature"
                return self.answer(200, {"result": "left_out", "message": files[path]})
            sha256 = hashlib.sha256(body).hexdigest()
            old = files.get(path)
            if isinstance(old, dict) and old["status"] in ("scanning", "awaiting_approval") and old["sha256"] != sha256:
                return self.answer(200, {"result": "kept", "message": "The version you sent before is still being checked or reviewed."})
            made = {"id": str(uuid.uuid4()), "owner": owner, "path": path, "content": body, "sha256": sha256, "status": "scanning", "looks": 0}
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
