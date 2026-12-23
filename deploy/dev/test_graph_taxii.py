"""Loopback-only stand-in for Microsoft Graph, Key Vault, a TAXII 2.1 feed and Azure's identity endpoint.

Prints the HTTPS port, then the identity port. `status` holds the answer Graph gives, and `feed`
the one the feed gives. `objects.json` is a list of [date added, object] pairs."""
import base64
import http.server
import json
import pathlib
import ssl
import sys
import threading
import urllib.parse

root = pathlib.Path(sys.argv[3])
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(sys.argv[1], sys.argv[2])
TAXII = "application/taxii+json;version=2.1"


class Quiet(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def answer(self, status, body=b"", **headers):
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name.replace("_", "-"), value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Https(Quiet):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        status = int((root / "status").read_text())
        if self.headers.get("Authorization") != "Bearer graph-token":
            status = 401
        if self.path != "/v1.0/users/brigalow@example.test/sendMail":
            status = 404
        if status == 202:
            with (root / "mail.jsonl").open("a") as out:
                out.write(json.dumps(body) + "\n")
        self.answer(status)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        query = dict(urllib.parse.parse_qsl(query))
        if path == "/secrets/threat-feed":
            # `vault` holds the status Key Vault gives, then the password.
            status, _, password = (root / "vault").read_text().partition(" ")
            if self.headers.get("Authorization") != "Bearer graph-token":
                status = 401
            return self.answer(int(status), json.dumps({"value": password}).encode())
        wanted = "Basic " + base64.b64encode(b"agency:feed-password").decode()
        status = int((root / "feed").read_text())
        if self.headers.get("Authorization") != wanted:
            status = 401
        elif path != "/api/collections/1/objects/":
            status = 404
        elif self.headers.get("Accept") != TAXII:
            status = 406
        elif query.get("match[type]") not in ("indicator", "attack-pattern"):
            status = 400
        if status != 200:
            return self.answer(status, Location="https://elsewhere.example/")
        objects = [o for o in json.loads((root / "objects.json").read_text()) if o[0] > query.get("added_after", "")]
        # Two at a time, so following pages is tested too.
        start = int(query.get("next", 0))
        page, more = objects[start:start + 2], len(objects) > start + 2
        envelope = {"more": more, "objects": [o[1] for o in page]} | ({"next": str(start + 2)} if more else {})
        dates = {"X_TAXII_Date_Added_Last": page[-1][0]} if page else {}
        self.answer(200, json.dumps(envelope).encode(), Content_Type=TAXII, **dates)


class Identity(Quiet):
    def do_GET(self):
        query = dict(urllib.parse.parse_qsl(self.path.partition("?")[2]))
        good = self.headers.get("X-IDENTITY-HEADER") == "test-header" and query["resource"].startswith("https://127.0.0.1:")
        body = {"access_token": "graph-token", "expires_on": "4102444800"} if good else {}
        self.answer(200 if good else 400, json.dumps(body).encode(), Content_Type="application/json")


ports = []
for handler in (Https, Identity):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    if handler is Https:
        server.socket = context.wrap_socket(server.socket, server_side=True)
    ports.append(server.server_address[1])
    threading.Thread(target=server.serve_forever).start()
print(*ports, flush=True)
