# /// script
# requires-python = ">=3.11"
# dependencies = ["pillow"]
# ///
"""Photographs Brigalow's own pages, using the sample people and scripts from its tests.

BRIGALOW_UI_DIR=/tmp/pages cargo test -p brigalow-server --lib
uv run docs/documents/build/screenshots.py /tmp/pages          every picture
uv run docs/documents/build/screenshots.py /tmp/pages email    some of them
"""
import concurrent.futures
import http.server
import json
import pathlib
import subprocess
import sys
import tempfile
import threading
import time

from PIL import Image

REPO = pathlib.Path(__file__).resolve().parents[3]
STATIC = REPO / "crates/brigalow-server/static"
CHROME = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
OUT = pathlib.Path(__file__).resolve().parents[1] / "images"
# Narrow enough that the words are still readable on a printed page.
WIDTH = 960
# name: (page, height to show). To show only part of one, name what to show instead: ids of headings for their panels, or
# "selector|words" for the first match with those words in it. The picture has everything from the first to the last.
SHOTS = {
    "still-needed": ("script-still-needed", "needed-heading"), "user-owns": ("user-owns", "owns-heading"), "signed-hand-over": ("signed-hand-over", 760), "review-period": ("retention-review", "review-heading"),
    "marked": ("marked", 1010),
    "policies-waiting": ("policies-waiting", "waiting-heading"),
    "lock-warning": ("scripts?lock=yes", 520),
    "overview": ("overview", 760), "overview-author": ("overview-developer", 700), "scripts": ("scripts", 800), "scripts-errors": ("scripts-errors", 560), "checking": ("script-checking", 560),
    "signed": ("script-signed", 640), "line-endings": ("script-line-endings", 700), "indicators-none": ("script-signed", "indicators-heading"), "indicators-found": ("script-blocked", "indicators-heading"), "review": ("script-review", 860), "own": ("script-own", 600), "rejected": ("script-rejected", 600), "blocked": ("script-blocked", 760), 
    "failed": ("script-failed", 560), "waiting-service": ("script-waiting-service", 560), "approvals": ("approvals", 660), "build-request": ("request", 820), "users": ("users", 760), "user": ("user", 1080), "user-blocked": ("user-blocked", 600), "user-yourself": ("user-yourself", 560),
    "audit-log": ("audit-log", 820), "audit-refused": ("audit-log", "tbody tr|refused"), "siem": ("siem", 820), "threats": ("threats", 860), "email": ("email", 760), "message": ("mail-review", 640),
    "siem-failing": ("siem-several", ".panel|Not getting through"), "email-failing": ("email-failing", 520), "listed": ("script-listed", 760),
    "macro-scripts": ("scripts-with-macros", 590), "macro-review": ("macro-review", 860), "macro-findings": ("macro-review", "found-heading", "macros-heading"), "users-teams": ("users-teams", 1000), "user-in-teams": ("user-in-teams", 1180), "scripts-not-yet": ("scripts-not-yet", "no-key-heading"), "policies-projects": ("policies-missing-in-projects", "missing-heading"), "macro-words": ("macro-review", "words-heading"), "macro-code": ("macro-review", "source-heading", ".decide|Your decision"),
    "macro-signed": ("macro-signed", 600), "macro-blocked": ("macro-blocked", 580), "user-types": ("user", ".panel-header|What they can upload", ".actions|Save access"),
    "program-upload": ("scripts-with-everything", 860), "program-review": ("installer-review", 860), "program-about": ("installer-review", "about-heading"), "program-findings": ("installer-review", "found-heading", "source-heading"),
    "retention": ("retention-starting", 1130), "deleted": ("script-deleted", 600), "program-signed": ("installer-signed", 600), "program-blocked": ("installer-blocked", 620),
    "policies": ("policies", 620), "policies-missing": ("policies-missing", 420), "policies-by-kind": ("policies-by-kind", 620), "asked-again": ("script-asked-again", 620), "changed-mind": ("script-approved-once", 560), "withdraw": ("script-own", ".panel|Found a mistake?"), "withdrawn": ("script-withdrawn", 480), "replaced": ("script-replaced", "replaced-heading"), "other-versions": ("script-other-versions", "others-heading"), "same-code": ("signed-same-code", "signed-heading"), "same-lines": ("signed-same-lines", "signed-heading"), "trusted-builds": ("users", "builds-heading"), "mistake": ("script-rejected-by-you", "mistake-heading"), "taken-out": ("threats-taken-out", "gone-1"), "setup-signing": ("keys-setup", "setup-heading"), "for-computers": ("key-in-use", "computers-heading"), "key-doubts": ("key-doubts", "doubts-heading"), "who-approves": ("pairs", 760), "rules-then": ("script-rules", "rules-heading"), "certificate-request": ("key-request", "csr-out-heading"), "folder-result": ("folder-finished", 1250), "folder-unmet": ("folder-unmet", "unmet-heading"), "spreadsheet-made": ("audit-spreadsheet", 620), "folder-hidden": ("folder-hidden", "hidden-heading"), "folder-older": ("folder-older", "older-heading"), "numbers": ("numbers", 1024), "opened-by": ("script-opened", "opened-heading"), "same-file": ("script-twin", "twin-heading"), "loaded-by": ("script-loaded-by", "loaded-by-heading"), "never-read": ("script-never-read", "never-read-heading"), "short-lived": ("script-short-lived", "rules-heading"), "users-check": ("users-gaps", "gaps-heading"), "hidden-text": ("script-hidden-text", "source-heading"), "email-none": ("email-none", 850), "downloads-build": ("downloads-build", "downloads-heading"), "from-a-build": ("script-build-github", "decide-heading"), "build-origin": ("script-build-github", "build-heading"), "from-a-token": ("script-from-a-token", "decide-heading"), "like-stopped": ("script-like-a-stopped-one", "like-heading"), "policy-form": ("policies", "details|Create a policy"), "policy-groups": ("policies", "fieldset|Who approves requests"), "keys": ("keys", 700), "key-next": ("key-detail", 860), "key-disable": ("key-in-use?open=stop", 620), "key-off": ("script-key-off", 560), "key-still-on": ("key-disabled", "stays-heading"), "key-revoked": ("key-revoked", "revoked-heading"), "overview-key-revoked": ("overview-key-revoked", 620), "overview-second-person": ("overview-second-person", 620), "about": ("about", 620), "signing-out": ("sign-in-over", 420), "downloads": ("downloads", 620), "overview-alerts": ("overview-alerts", 960), "hold": ("script-on-hold", 700), "review-changes": ("script-review-changes", "found-heading", "changes-heading"), "review-refused": ("script-review-changes", "refused-heading"), "review-same": ("script-review-same", "changes-heading"), "review-by-choice": ("script-review-by-choice", 560), "review-windows": ("script-review-windows", "windows-heading"), "signed-files": ("signed-files", 960), "needs-a-reviewer": ("script-news-reader", 760), "signed-blocked": ("signed-blocked", 700), "no-access": ("sign-in-no-access", 500), "reject": ("script-review?open=reject", 620),
}
# folder-choose.png isn't in this list, because a person has to choose a folder first. It's the page "folders", after choosing one.
# An email is narrower than a page. Tables with many columns need more room.
WIDTHS = {"message": 660, "no-access": 660, "keys": 1180, "policies": 1180, "policies-by-kind": 1180}
PAGES = pathlib.Path(sys.argv[1])
PLACES = {}
# Opens what's closed, finds what to show, and says where it is.
FIND = """<script>addEventListener('load', async () => {
  await document.fonts.ready;
  const found = %s.map(what => {
    const [where, words] = what.split('|');
    if (!words) return document.getElementById(where).closest('.panel');
    return [...document.querySelectorAll(where)].find(e => e.textContent.includes(words));
  });
  for (const e of found) { const closed = e.closest('details'); if (closed) closed.open = true; }
  const boxes = found.map(e => e.getBoundingClientRect());
  const box = [Math.min(...boxes.map(b => b.left)), Math.min(...boxes.map(b => b.top)), Math.max(...boxes.map(b => b.right)), Math.max(...boxes.map(b => b.bottom))];
  const say = new XMLHttpRequest(); say.open('GET', '/place/%s?' + box.join(), false); say.send();
});</script>"""


class Server(http.server.ThreadingHTTPServer):
    request_queue_size = 128


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path.split("?")[0]
        name = pathlib.PurePosixPath(path).name
        if path.startswith("/place/"):
            PLACES[name] = [float(n) for n in self.path.split("?")[1].split(",")]
            self.send_response(204)
            return self.end_headers()
        files = {"/static/ui-sdk.css": next(STATIC.glob("vendor/ui-sdk-core-*.css"))}
        file = files.get(path) or (STATIC / "vendor/fonts" / name if "/fonts/" in path else STATIC / name if path.startswith("/static/") else PAGES / f"{name}.html")
        kind = {".css": "text/css", ".js": "text/javascript", ".svg": "image/svg+xml", ".png": "image/png", ".woff2": "font/woff2"}.get(file.suffix, "text/html; charset=utf-8")
        if not file.is_file():
            return self.send_error(404)
        self.send_response(200)
        self.send_header("content-type", kind)
        self.end_headers()
        body = file.read_bytes()
        # Opens a dialog that needs a click, such as "are you sure?".
        if "?open=" in self.path:
            body += f"<script>document.getElementById('{self.path.split('=')[1]}').showPopover()</script>".encode()
        # The warning before a page locks, which comes after 13 minutes.
        if "?lock=" in self.path:
            body += b"<script>document.querySelector('[data-lock-warning]').append(document.querySelector('[data-lock-words]').content.cloneNode(true)); document.querySelector('[data-lock-warning]').showPopover()</script>"
        if "?show=" in self.path:
            shot = self.path.split("=")[1]
            body += (FIND % (json.dumps(SHOTS[shot][1:]), shot)).encode()
        # In a real email, the logo travels inside the message.
        self.wfile.write(body.replace(b"cid:brigalow-logo", b"/static/mail-logo.png"))

    def log_message(self, *_):
        pass


def shoot(item):
    name, (page, height, *_) = item
    width = WIDTHS.get(name, WIDTH)
    part = isinstance(height, str)
    if part:
        page, height = f"{page}?show={name}", 3600
    with tempfile.TemporaryDirectory() as profile:
        raw = pathlib.Path(profile) / "shot.png"
        subprocess.run([CHROME, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--force-device-scale-factor=1.75", f"--user-data-dir={profile}/p", f"--window-size={width},{height}",
                        "--virtual-time-budget=3000", "--blink-settings=preferredColorScheme=1", f"--screenshot={raw}", f"http://127.0.0.1:{port}/{page}"], check=True, capture_output=True)
        image = Image.open(raw).convert("RGB")
        if part:
            left, top, right, bottom = PLACES[name]
            scale, room = image.width / width, 12
            image = image.crop([int(n * scale) for n in (left - room, max(top - room, 0), right + room, bottom + room)])
        if len(image.getcolors(1 << 24) or [0] * 9) < 3:
            raise SystemExit(f"{name} is empty")
        # Cut the empty space under short pages: rows where everything right of the menu is one colour.
        content = image.crop((int(image.width * 0.25), 0, image.width, image.height))
        bottom = image.height
        while bottom > 600 and not part and len(content.crop((0, bottom - 12, content.width, bottom)).getcolors(64) or [0] * 9) <= 2:
            bottom -= 12
        image.crop((0, 0, image.width, image.height if part else min(image.height, bottom + 36))).quantize(128, dither=Image.Dither.NONE).save(OUT / f"{name}.png", optimize=True)
    return name


def keep_trying(item):
    # On a busy computer, Chrome sometimes stops before it starts.
    for _ in range(3):
        try:
            return shoot(item)
        except subprocess.CalledProcessError:
            time.sleep(2)
    return shoot(item)


server = Server(("127.0.0.1", 0), Handler)
port = server.server_port
threading.Thread(target=server.serve_forever, daemon=True).start()
with concurrent.futures.ThreadPoolExecutor(3) as pool:
    print(*pool.map(keep_trying, [s for s in SHOTS.items() if s[0] in sys.argv[2:] or not sys.argv[2:]]))
