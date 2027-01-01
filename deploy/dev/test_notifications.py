"""Loopback-only signed notification receiver. Generated secrets; no request logging."""
import base64
import hashlib
import hmac
import http.server
import json
import pathlib
import ssl
import sys
import time

root = pathlib.Path(sys.argv[3])
secret = (root / "secret").read_bytes().rstrip(b"\n")
seen = set()

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        size = int(self.headers.get("Content-Length", "0"))
        if not 0 < size <= 8192:
            self.send_error(413)
            return
        body = self.rfile.read(size)
        expected = hmac.new(secret, b"brigalow.notification.v1\n" + body, hashlib.sha256).digest()
        supplied = base64.b64decode(self.headers.get("x-brigalow-signature", ""), validate=True)
        if not hmac.compare_digest(supplied, expected):
            self.send_error(403)
            return
        event = json.loads(body)
        if abs(time.time() - event["at"]) > 60:
            self.send_error(403)
            return
        with (root / "arrivals").open("a") as out:
            out.write(event["event_id"] + "\n")
        # Handled before, and the answer was lost. It's answered as if it were new, or it would be sent again.
        if event["event_id"] in seen:
            self.send_response(204)
            self.end_headers()
            return
        # Before the event is written down, because the test changes the answer as soon as it sees it.
        status = (root / "status").read_text()
        if status == "lost" or status.startswith("2"):
            seen.add(event["event_id"])
        with (root / "events.jsonl").open("a") as out:
            out.write(json.dumps(event) + "\n")
        if status in ("lost", "slow"):
            # Brigalow waits three seconds for an answer.
            time.sleep(4 if status == "slow" else 0)
            self.close_connection = True
            return
        status = int(status)
        self.send_response(status)
        if status == 302:
            self.send_header("Location", "/redirected")
        self.end_headers()

server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(sys.argv[1], sys.argv[2])
server.socket = ctx.wrap_socket(server.socket, server_side=True)
print(server.server_port, flush=True)
server.serve_forever()
