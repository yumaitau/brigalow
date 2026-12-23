"""Loopback-only stand-in for Microsoft Graph and sign-in, Key Vault, a TAXII 2.1 feed and Azure's identity endpoint.

Prints the HTTPS port, then the identity port. `status` holds the answer Graph gives, and `feed`
the one the feed gives. `entra` holds the error code sign-in to another tenant gives, or 0. `objects.json` is a list of [date added, object] pairs."""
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
        body = self.rfile.read(int(self.headers["Content-Length"]))
        if self.path.endswith("/token"):
            return self.sign_in(dict(urllib.parse.parse_qsl(body.decode())))
        body = json.loads(body)
        status = int((root / "status").read_text())
        # Each mailbox only accepts a token from its own tenant.
        tokens = {"/v1.0/users/brigalow@example.test/sendMail": "graph-token", "/v1.0/users/brigalow@elsewhere.test/sendMail": "elsewhere-token"}
        if self.path not in tokens:
            status = 404
        elif self.headers.get("Authorization") != "Bearer " + tokens[self.path]:
            status = 401
        if status == 202:
            with (root / "mail.jsonl").open("a") as out:
                out.write(json.dumps(body) + "\n")
        self.answer(status)

    def sign_in(self, form):
        with (root / "sign-ins").open("a") as out:
            out.write("x")
        code = int((root / "entra").read_text())
        good = {
            "grant_type": "client_credentials", "client_id": "00000000-0000-0000-0000-000000000009", "client_assertion": "exchange-token",
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "scope": f"https://127.0.0.1:{self.server.server_address[1]}/.default"}
        if self.path != "/00000000-0000-0000-0000-000000000008/oauth2/v2.0/token" or form != good:
            code = 900144
        body = {"error": "invalid_client", "error_codes": [code]} if code else {"access_token": "elsewhere-token", "expires_in": 3599, "token_type": "Bearer"}
        self.answer(400 if code else 200, json.dumps(body).encode(), Content_Type="application/json")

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
        exchange = query["resource"] == "api://AzureADTokenExchange"
        good = self.headers.get("X-IDENTITY-HEADER") == "test-header" and (exchange or query["resource"].startswith("https://127.0.0.1:"))
        body = {"access_token": "exchange-token" if exchange else "graph-token", "expires_on": "4102444800"} if good else {}
        self.answer(200 if good else 400, json.dumps(body).encode(), Content_Type="application/json")


ports = []
for handler in (Https, Identity):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    if handler is Https:
        server.socket = context.wrap_socket(server.socket, server_side=True)
    ports.append(server.server_address[1])
    threading.Thread(target=server.serve_forever).start()
print(*ports, flush=True)
