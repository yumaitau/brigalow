"""Loopback-only stand-in for a SIEM: HTTPS and syslog over TLS. Prints both ports."""
import http.server
import json
import pathlib
import socketserver
import ssl
import sys
import threading
import time

root = pathlib.Path(sys.argv[3])
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(sys.argv[1], sys.argv[2])


class Https(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"])).decode()
        status = int((root / "status").read_text())
        if self.headers.get("Authorization") not in ("Splunk siem-token", "Bearer siem-token"):
            status = 403
        if status == 200:
            decoder, events, at = json.JSONDecoder(), [], 0
            while at < len(body):
                value, at = decoder.raw_decode(body, at)
                events += value if isinstance(value, list) else [value]
            with (root / (self.path.strip("/") + ".jsonl")).open("a") as out:
                out.writelines(json.dumps(event) + "\n" for event in events)
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.end_headers()


class Syslog(socketserver.StreamRequestHandler):
    def handle(self):
        # A busy receiver may not start reading until the sender has finished. Nothing may be lost then.
        time.sleep(0.5)
        with (root / "syslog.jsonl").open("a") as out:
            while length := b"".join(iter(lambda: self.rfile.read(1).strip(), b"")):
                out.write(json.dumps(self.rfile.read(int(length)).decode()) + "\n")


ports = []
for kind, handler in ((http.server.ThreadingHTTPServer, Https), (socketserver.ThreadingTCPServer, Syslog)):
    server = kind(("127.0.0.1", 0), handler)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    ports.append(server.server_address[1])
    threading.Thread(target=server.serve_forever).start()
print(*ports, flush=True)
