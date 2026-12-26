#!/usr/bin/env python3
"""Checks every page of Brigalow's website against WCAG 2.2 A and AA with axe-core, on a wide screen and a narrow one.
It also looks for anything cut off, on those and on a screen in between.

    BRIGALOW_UI_DIR=/tmp/pages cargo test -p brigalow-server --lib
    python3 scripts/accessibility.py /tmp/pages

It uses the sample pages that the tests write, and needs only Chrome. An automatic check finds some problems and not
others, so it doesn't show that Brigalow meets WCAG. docs/compliance/accessibility.md says what else we've tried.
"""
import base64
import concurrent.futures
import hashlib
import http.server
import io
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
STATIC = ROOT / "crates/brigalow-server/static"
AXE = "https://registry.npmjs.org/axe-core/-/axe-core-4.14.1.tgz"
AXE_SHA512 = "FHfa+lmNjQZfJz1q8wKqIDwC6DExcHt/pkjNQb09a3NPjCKg2rhu5qb2S4r76ASyFNNtuFooJpZe37OgudVGtQ=="
CHROMES = ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
# An email isn't a web page, so it has no landmarks. The browser leaves this page as soon as it opens.
EMAIL_RULES = {"region", "landmark-one-main"}
SKIP = {"sign-in-complete"}
WIDTHS = (1280, 320, 800)
# The rules give the same answers at every width, so here it only looks for what's cut off.
BETWEEN = 800
KINDS = {".css": "text/css", ".js": "text/javascript", ".svg": "image/svg+xml", ".png": "image/png", ".woff2": "font/woff2"}
# Opens each page in a frame of the right width, runs axe-core inside it, and sends back what it says.
RUNNER = """<!doctype html><title>Checking</title><style>body{margin:0}iframe{border:0;height:900px}</style><body><script>
// Brigalow's pages never scroll sideways, so anything too wide is cut off. Something that scrolls by itself is fine, and so
// is text only a screen reader gets, which is squeezed into a pixel.
function cutOff(e, view, width) {
  const box = e.getBoundingClientRect();
  if (!box.width || !box.height || box.right <= width + 1 || e.closest('svg') || view.getComputedStyle(e).visibility === 'hidden') return false;
  for (let up = e; up; up = up.parentElement) {
    const style = view.getComputedStyle(up);
    if (up !== e && ['auto', 'scroll'].includes(style.overflowX) && up.scrollWidth > up.clientWidth) return false;
    if (style.overflowX === 'hidden' && up.getBoundingClientRect().width <= 2) return false;
  }
  return true;
}
(async () => {
  const pages = %s, width = %s, between = %s, found = [];
  let checked = 0;
  const soon = (what, wait) => Promise.race([wait, new Promise((_, fail) => setTimeout(() => fail(what + ' took too long'), 20000))]);
  for (const page of pages) {
    const frame = document.createElement('iframe');
    frame.style.width = width + 'px';
    frame.src = '/pages/' + page;
    try {
      await soon('Opening it', new Promise(done => { frame.onload = done; document.body.append(frame); }));
      const inside = frame.contentDocument;
      if ([...inside.querySelectorAll('link[rel=stylesheet]')].some(l => !l.sheet)) throw 'Its styles did not load';
      await soon('Loading axe-core', new Promise((done, fail) => { const s = inside.createElement('script'); s.src = '/axe.js'; s.onload = done; s.onerror = fail; inside.head.append(s); }));
      const tags = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice'];
      const look = async part => {
        const result = width === between ? { violations: [] } : await soon('Checking it', frame.contentWindow.axe.run(part, { runOnly: { type: 'tag', values: tags } }));
        for (const v of result.violations) for (const n of v.nodes) found.push({ page, width, rule: v.id, help: v.help, html: n.html.slice(0, 160) });
        for (const e of part.querySelectorAll('*')) if (cutOff(e, frame.contentWindow, width)) found.push({ page, width, rule: 'reflow', help: 'Part of this is off the side of the screen', html: e.outerHTML.slice(0, 160) });
      };
      // axe-core skips what nobody can see, so open everything that starts closed.
      for (const e of inside.querySelectorAll('details')) e.open = true;
      await look(inside);
      for (const box of inside.querySelectorAll('[popover]')) { box.showPopover(); await look(box); box.hidePopover(); }
      checked += 1;
    } catch (error) { found.push({ page, width, rule: 'could-not-check', help: String(error), html: '' }); }
    frame.remove();
  }
  await fetch('/done?' + width, { method: 'POST', body: JSON.stringify({ checked, found }) });
})();
</script>"""


def fetch_axe():
    for wait in (5, 15, 30, 0):
        try:
            with urllib.request.urlopen(AXE, timeout=60) as answer:
                package = answer.read()
            break
        except OSError as error:
            if not wait:
                raise SystemExit(f"Couldn't download axe-core: {error}")
            time.sleep(wait)
    if base64.b64encode(hashlib.sha512(package).digest()).decode() != AXE_SHA512:
        raise SystemExit("axe-core isn't the version we chose, so it wasn't used")
    with tarfile.open(fileobj=io.BytesIO(package)) as files:
        return files.extractfile("package/axe.min.js").read()


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    folder = pathlib.Path(sys.argv[1])
    pages = sorted(p.stem for p in folder.glob("*.html") if p.stem not in SKIP)
    if len(pages) < 100:
        raise SystemExit(f"Only {len(pages)} pages in {folder}. Run the tests first, with BRIGALOW_UI_DIR set to it")
    chrome = os.environ.get("CHROME") or next((c for c in CHROMES if shutil.which(c)), None)
    if not chrome:
        raise SystemExit("This needs Chrome. Set CHROME to where it is")
    axe, answers = fetch_axe(), {}
    opened, finished = ({width: threading.Event() for width in WIDTHS} for _ in range(2))

    class Handler(http.server.BaseHTTPRequestHandler):
        def reply(self, body, kind="text/html; charset=utf-8", status=200):
            self.send_response(status)
            self.send_header("content-type", kind)
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            path = self.path.split("?")[0]
            name = pathlib.PurePosixPath(path).name
            if path == "/":
                width = int(self.path.split("?")[1])
                opened[width].set()
                return self.reply((RUNNER % (json.dumps(pages), width, BETWEEN)).encode())
            if path == "/axe.js":
                return self.reply(axe, KINDS[".js"])
            if path.startswith("/pages/"):
                return self.reply((folder / f"{name}.html").read_bytes())
            files = {"/static/ui-sdk.css": next(STATIC.glob("vendor/ui-sdk-core-*.css")), "/static/htmx.js": next(STATIC.glob("vendor/htmx-*.js"))}
            file = files.get(path) or (STATIC / "vendor/fonts" / name if "/fonts/" in path else STATIC / name)
            if path.startswith("/static/") and file.is_file():
                return self.reply(file.read_bytes(), KINDS.get(file.suffix, "application/octet-stream"))
            self.reply(b"", status=404)

        def do_POST(self):
            width = int(self.path.split("?")[1])
            answers[width] = json.loads(self.rfile.read(int(self.headers["content-length"])))
            self.reply(b"")
            finished[width].set()

        def log_message(self, *_):
            pass

    class Server(http.server.ThreadingHTTPServer):
        # Three browsers ask at once. One that's turned away would show a page without its styles.
        request_queue_size = 512
        daemon_threads = True

        def handle_error(self, *_):
            pass  # A browser that closes a page early isn't a problem. A page that didn't load is, and it's reported.

    server = Server(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    def check(width):
        # On a busy computer, Chrome sometimes starts and never opens the page.
        for _ in range(3):
            with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as profile:
                browser = subprocess.Popen([chrome, "--headless=new", "--disable-gpu", "--no-first-run", "--window-size=1400,1000", f"--user-data-dir={profile}", *(["--no-sandbox"] if os.environ.get("CI") else []),
                                            f"http://127.0.0.1:{server.server_port}/?{width}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                try:
                    if opened[width].wait(45):
                        return finished[width].wait(600)
                finally:
                    browser.kill()
                    browser.wait(30)
        return False

    with concurrent.futures.ThreadPoolExecutor(len(WIDTHS)) as pool:
        if not all(pool.map(check, WIDTHS)):
            raise SystemExit("Chrome didn't open the pages, or didn't finish in 10 minutes")
    answer = {"checked": sum(a["checked"] for a in answers.values()), "found": [one for a in answers.values() for one in a["found"]]}
    problems = {}
    for one in answer["found"]:
        if one["page"].startswith("mail-") and one["rule"] in EMAIL_RULES:
            continue
        problems.setdefault((one["rule"], one["help"], one["html"]), []).append(f"{one['page']} at {one['width']}")
    for (rule, about, html), where in problems.items():
        print(f"{rule}: {about}\n    {html}\n    on {', '.join(where[:4])}{f' and {len(where) - 4} more' if len(where) > 4 else ''}")
    wanted = len(pages) * len(WIDTHS)
    print(f"{answer['checked']} of {wanted} checks finished. {len(problems)} kinds of problem in {len(pages)} pages")
    sys.exit(1 if problems or answer["checked"] != wanted else 0)


if __name__ == "__main__":
    main()
