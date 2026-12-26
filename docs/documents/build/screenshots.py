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
import pathlib
import subprocess
import sys
import tempfile
import threading

from PIL import Image

REPO = pathlib.Path(__file__).resolve().parents[3]
STATIC = REPO / "crates/brigalow-server/static"
CHROME = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
OUT = pathlib.Path(__file__).resolve().parents[1] / "images"
# Narrow enough that the words are still readable on a printed page.
WIDTH = 960
# name: (page, height to show), then how much to cut off the left and top to show one panel, and where to stop
SHOTS = {
    "overview": ("overview", 760), "overview-author": ("overview-developer", 700), "scripts": ("scripts", 800), "scripts-errors": ("scripts-errors", 560), "checking": ("script-checking", 560),
    "signed": ("script-signed", 640), "line-endings": ("script-line-endings", 700), "indicators-none": ("script-signed", 940, 232, 612), "indicators-found": ("script-blocked", 1034, 232, 664), "review": ("script-review", 860), "own": ("script-own", 600), "rejected": ("script-rejected", 600), "blocked": ("script-blocked", 760), 
    "failed": ("script-failed", 560), "approvals": ("approvals", 660), "users": ("users", 760), "user": ("user", 1080), "user-blocked": ("user-blocked", 600), "user-yourself": ("user-yourself", 560),
    "audit-log": ("audit-log", 820), "audit-refused": ("audit-log", 1500, 232, 1048, 1250), "siem": ("siem", 820), "threats": ("threats", 860), "email": ("email", 760), "message": ("mail-review", 640),
    "siem-failing": ("siem-several", 1560, 232, 1040), "email-failing": ("email-failing", 520), "listed": ("script-listed", 760),
    "macro-scripts": ("scripts-with-macros", 590), "macro-review": ("macro-review", 860), "macro-findings": ("macro-review", 2000, 232, 922, 1800), "macro-code": ("macro-review", 2600, 232, 1806),
    "macro-signed": ("macro-signed", 600), "macro-blocked": ("macro-blocked", 580), "user-types": ("user", 1520, 232, 1118, 1490),
    "program-upload": ("scripts-with-everything", 860), "program-review": ("installer-review", 860), "program-about": ("installer-review", 3000, 232, 560, 1108), "program-findings": ("installer-review", 3000, 232, 1436, 2652),
    "retention": ("retention-starting", 1130), "deleted": ("script-deleted", 600), "program-signed": ("installer-signed", 600), "program-blocked": ("installer-blocked", 620),
    "policies": ("policies", 620), "policy-form": ("policies", 2420, 232, 1448, 2420), "keys": ("keys", 700), "key-next": ("key-detail", 860), "key-disable": ("key-detail?open=stop", 620), "hold": ("script-on-hold", 700), "review-changes": ("script-review-changes", 2400, 232, 1152, 1872), "review-refused": ("script-review-changes", 2400, 232, 576, 800), "review-same": ("script-review-same", 2400, 232, 1154, 1350), "review-by-choice": ("script-review-by-choice", 560), "signed-files": ("signed-files", 960), "needs-a-reviewer": ("script-news-reader", 760), "signed-blocked": ("signed-blocked", 700),
}
# An email is narrower than a page. Tables with many columns need more room.
WIDTHS = {"message": 660, "keys": 1180, "policies": 1180}
PAGES = pathlib.Path(sys.argv[1])


class Server(http.server.ThreadingHTTPServer):
    request_queue_size = 128


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path.split("?")[0]
        name = pathlib.PurePosixPath(path).name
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
        # In a real email, the logo travels inside the message.
        self.wfile.write(body.replace(b"cid:brigalow-logo", b"/static/mail-logo.png"))

    def log_message(self, *_):
        pass


def shoot(item):
    name, (page, height, *corner) = item
    width = WIDTHS.get(name, WIDTH)
    with tempfile.TemporaryDirectory() as profile:
        raw = pathlib.Path(profile) / "shot.png"
        subprocess.run([CHROME, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--force-device-scale-factor=1.75", f"--user-data-dir={profile}/p", f"--window-size={width},{height}",
                        "--virtual-time-budget=3000", "--blink-settings=preferredColorScheme=1", f"--screenshot={raw}", f"http://127.0.0.1:{port}/{page}"], check=True, capture_output=True)
        image = Image.open(raw).convert("RGB")
        if corner:
            left, top, stop = (int(n * image.width / WIDTH) for n in (*corner, height)[:3])
            image = image.crop((left, top, image.width, stop))
        # Cut the empty space under short pages: rows where everything right of the menu is one colour.
        content = image.crop((int(image.width * 0.25), 0, image.width, image.height))
        bottom = image.height
        while bottom > 600 and not corner and len(content.crop((0, bottom - 12, content.width, bottom)).getcolors(64) or [0] * 9) <= 2:
            bottom -= 12
        image.crop((0, 0, image.width, image.height if corner else min(image.height, bottom + 36))).quantize(128, dither=Image.Dither.NONE).save(OUT / f"{name}.png", optimize=True)
    return name


server = Server(("127.0.0.1", 0), Handler)
port = server.server_port
threading.Thread(target=server.serve_forever, daemon=True).start()
with concurrent.futures.ThreadPoolExecutor(5) as pool:
    print(*pool.map(shoot, [s for s in SHOTS.items() if s[0] in sys.argv[2:] or not sys.argv[2:]]))
