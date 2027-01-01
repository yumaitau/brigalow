#!/usr/bin/env python3
"""Checks every page of Brigalow's website against WCAG 2.2 A and AA with axe-core: on a wide screen and a narrow one, in
light colours and dark ones. It also looks for anything cut off on those, when zoomed in, and with more space in the text,
and for a page whose own scripts stop with an error.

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
# Each group has a browser to itself. The rules give the same answers at every width, so the last group only looks for what's
# cut off: on a tablet or at about 160%, at 200%, and with the spacing that WCAG 1.4.12 says people must be able to choose.
LOOKS = (
    ({"name": "1280", "width": 1280, "rules": True},),
    ({"name": "320", "width": 320, "rules": True},),
    ({"name": "1280 in dark colours", "width": 1280, "rules": True, "dark": True},),
    ({"name": "800", "width": 800}, {"name": "640", "width": 640}),
    tuple({"name": f"{width} with more space in the text", "width": width, "spaced": True} for width in (320, 800, 1280)),
)
KINDS = {".css": "text/css", ".js": "text/javascript", ".svg": "image/svg+xml", ".png": "image/png", ".woff2": "font/woff2"}
# Every page gets this before its own scripts. One that stops leaves out whatever came after it, and nobody sees that.
LISTENER = b"""<script>window.stopped = []; addEventListener('error', e => e instanceof ErrorEvent && stopped.push(`${e.message} (${e.filename.split('/').pop()}, line ${e.lineno})`)); addEventListener('unhandledrejection', e => stopped.push(String(e.reason)));</script>"""
# Opens each page in a frame of the right width, runs axe-core inside it, and sends back what it says.
RUNNER = """<!doctype html><title>Checking</title><style>body{margin:0}iframe{border:0;height:900px}</style><body><script>
// Brigalow's pages never scroll sideways, so anything too wide is cut off. Something that scrolls by itself is fine, and so
// is text only a screen reader gets, which is squeezed into a pixel.
function cutOff(e, view, width) {
  const box = e.getBoundingClientRect();
  // A scroll bar takes its own room on Windows and Linux.
  if (!box.width || !box.height || box.right <= Math.min(width, view.document.documentElement.clientWidth) + 1 || e.closest('svg') || view.getComputedStyle(e).visibility === 'hidden') return false;
  for (let up = e; up; up = up.parentElement) {
    const style = view.getComputedStyle(up);
    if (up !== e && ['auto', 'scroll'].includes(style.overflowX) && up.scrollWidth > up.clientWidth) return false;
    if (style.overflowX === 'hidden' && up.getBoundingClientRect().width <= 2) return false;
  }
  return true;
}
// Text that doesn't fit the box it's in, where the box hides the rest.
function hidden(e, view) {
  const style = view.getComputedStyle(e);
  if (e.clientHeight <= 2 || e.clientWidth <= 2 || !e.textContent.trim()) return false;
  const hides = way => ['hidden', 'clip'].includes(way);
  return (hides(style.overflowY) && e.scrollHeight > e.clientHeight + 2) || (hides(style.overflowX) && e.scrollWidth > e.clientWidth + 2);
}
// axe-core can't tell what's behind some text: a soft change of colour, a bar that floats over the page, the arrow in a list
// to choose from, a popover that it doesn't know is on top, a line of code that's wider than the page, or a line that's drawn beside it. Without those it can. Anything it still can't decide is a problem, apart
// from a single character, which is never on its own here.
const PLAIN = '.app{background:none!important}.sidebar{background:var(--side)!important}.decide{position:static!important}.lock-warning{z-index:9!important}select{background-image:none!important}code{display:block!important;white-space:pre-wrap!important}';
const SINGLE = ['nonBmp', 'shortTextContent'];
const SPACING = '*{line-height:1.5!important;letter-spacing:.12em!important;word-spacing:.16em!important}p{margin-bottom:2em!important}';
(async () => {
  const pages = %s, looks = %s, group = %s, found = [];
  let checked = 0;
  const soon = (what, wait) => Promise.race([wait, new Promise((_, fail) => setTimeout(() => fail(what + ' took too long'), 20000))]);
  for (const page of pages) for (const { name, width, rules, dark, spaced } of looks) {
    const frame = document.createElement('iframe');
    frame.style.width = width + 'px';
    frame.src = '/pages/' + page;
    try {
      await soon('Opening it', new Promise(done => { frame.onload = done; document.body.append(frame); }));
      const inside = frame.contentDocument;
      if ([...inside.querySelectorAll('link[rel=stylesheet]')].some(l => !l.sheet)) throw 'Its styles did not load';
      const bar = inside.createElement('style');
      bar.textContent = '::-webkit-scrollbar{width:15px}';
      inside.head.append(bar);
      inside.documentElement.style.colorScheme = dark ? 'dark' : 'light';
      if (spaced) { const more = inside.createElement('style'); more.textContent = SPACING; inside.head.append(more); }
      if (rules) await soon('Loading axe-core', new Promise((done, fail) => { const s = inside.createElement('script'); s.src = '/axe.js'; s.onload = done; s.onerror = fail; inside.head.append(s); }));
      const tags = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice'];
      const look = async part => {
        const axe = frame.contentWindow.axe, result = { violations: [] };
        if (rules) {
          const most = await soon('Checking it', axe.run(part, { runOnly: { type: 'tag', values: tags }, rules: { 'color-contrast': { enabled: false } } }));
          const plain = inside.createElement('style');
          plain.textContent = PLAIN;
          inside.head.append(plain);
          const colours = what => soon('Checking its colours', axe.run(what, { runOnly: ['color-contrast'], checks: { 'color-contrast': { options: { ignorePseudo: true } } } }));
          const unsure = found => found.incomplete.flatMap(v => v.nodes).filter(n => !SINGLE.includes(n.any[0]?.data?.messageKey));
          const first = await colours(part);
          result.violations = [...most.violations, ...first.violations];
          // Something partly out of sight, in a row that scrolls sideways, can be decided once it's in view and no open list of
          // filters is in front of it.
          for (const node of unsure(first)) {
            const e = inside.querySelector(node.target[0]);
            e.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' });
            const lists = [...inside.querySelectorAll('.filter[open]')].filter(list => !list.contains(e));
            for (const list of lists) list.open = false;
            const again = await colours(e);
            for (const list of lists) list.open = true;
            result.violations.push(...again.violations);
            if (unsure(again).length) result.violations.push({ id: 'contrast-not-decided', help: 'axe-core could not tell whether this can be read', nodes: unsure(again) });
          }
          plain.remove();
        }
        for (const v of result.violations) for (const n of v.nodes) found.push({ page, look: name, rule: v.id, help: v.help, html: n.html.slice(0, 160) });
        for (const e of part.querySelectorAll('*')) if (cutOff(e, frame.contentWindow, width)) found.push({ page, look: name, rule: 'reflow', help: 'Part of this is off the side of the screen', html: e.outerHTML.slice(0, 160) });
        if (spaced) for (const e of part.querySelectorAll('*')) if (hidden(e, frame.contentWindow)) found.push({ page, look: name, rule: 'text-spacing', help: 'Some of this text is hidden when it has more space', html: e.outerHTML.slice(0, 160) });
      };
      // axe-core skips what nobody can see, so open everything that starts closed.
      for (const e of inside.querySelectorAll('details')) e.open = true;
      await look(inside);
      for (const box of inside.querySelectorAll('[popover]:not([data-lock-warning], [data-news])')) { box.showPopover(); await look(box); box.hidePopover(); }
      const news = inside.querySelector('[data-news]');
      for (const words of news ? inside.querySelectorAll('template:is([data-news-words], [data-news-signed-out], [data-news-stopped])') : []) {
        news.replaceChildren(words.content.cloneNode(true));
        news.showPopover();
        await look(news);
        news.hidePopover();
      }
      const warning = inside.querySelector('[data-lock-warning]');
      if (inside.querySelector('[data-lock]') && !warning) throw 'It locks without a warning';
      if (warning) { warning.replaceChildren(inside.querySelector('[data-lock-words]').content.cloneNode(true)); warning.showPopover(); await look(warning); }
      for (const error of frame.contentWindow.stopped) found.push({ page, look: name, rule: 'script-error', help: 'A script on this page stopped', html: error });
      checked += 1;
    } catch (error) { found.push({ page, look: name, rule: 'could-not-check', help: String(error), html: '' }); }
    frame.remove();
  }
  await fetch('/done?' + group, { method: 'POST', body: JSON.stringify({ checked, found }) });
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
    opened, finished = ([threading.Event() for _ in LOOKS] for _ in range(2))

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
                group = int(self.path.split("?")[1])
                opened[group].set()
                return self.reply((RUNNER % (json.dumps(pages), json.dumps(LOOKS[group]), group)).encode())
            if path == "/axe.js":
                return self.reply(axe, KINDS[".js"])
            if path.startswith("/pages/"):
                page = (folder / f"{name}.html").read_bytes()
                # An email has no scripts.
                return self.reply(page.replace(b"<head>", b"<head>" + LISTENER, 1))
            files = {"/static/ui-sdk.css": next(STATIC.glob("vendor/ui-sdk-core-*.css")), "/static/htmx.js": next(STATIC.glob("vendor/htmx-*.js"))}
            file = files.get(path) or (STATIC / "vendor/fonts" / name if "/fonts/" in path else STATIC / name)
            if path == "/static/times.js":
                # The longest way to write a date, whichever language and time zone this computer has.
                script = file.read_bytes()
                if b"DateTimeFormat(undefined" not in script:
                    return self.reply(b"", status=404)
                return self.reply(script.replace(b"DateTimeFormat(undefined", b'DateTimeFormat("en-US"'), KINDS[".js"])
            if path.startswith("/static/") and file.is_file():
                return self.reply(file.read_bytes(), KINDS.get(file.suffix, "application/octet-stream"))
            self.reply(b"", status=404)

        def do_POST(self):
            group = int(self.path.split("?")[1])
            answers[group] = json.loads(self.rfile.read(int(self.headers["content-length"])))
            self.reply(b"")
            finished[group].set()

        def log_message(self, *_):
            pass

    class Server(http.server.ThreadingHTTPServer):
        # Five browsers ask at once. One that's turned away would show a page without its styles.
        request_queue_size = 512
        daemon_threads = True

        def handle_error(self, *_):
            pass  # A browser that closes a page early isn't a problem. A page that didn't load is, and it's reported.

    server = Server(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    def check(group):
        # On a busy computer, Chrome sometimes starts and never opens the page.
        for _ in range(3):
            with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as profile:
                browser = subprocess.Popen([chrome, "--headless=new", "--disable-gpu", "--no-first-run", "--window-size=1400,1000", f"--user-data-dir={profile}", *(["--no-sandbox"] if os.environ.get("CI") else []),
                                            f"http://127.0.0.1:{server.server_port}/?{group}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env={**os.environ, "TZ": "UTC"})
                try:
                    if opened[group].wait(45):
                        return finished[group].wait(600)
                finally:
                    browser.kill()
                    browser.wait(30)
        return False

    with concurrent.futures.ThreadPoolExecutor(len(LOOKS)) as pool:
        if not all(pool.map(check, range(len(LOOKS)))):
            raise SystemExit("Chrome didn't open the pages, or didn't finish in 10 minutes")
    answer = {"checked": sum(a["checked"] for a in answers.values()), "found": [one for a in answers.values() for one in a["found"]]}
    problems = {}
    for one in answer["found"]:
        if one["page"].startswith("mail-") and one["rule"] in EMAIL_RULES:
            continue
        problems.setdefault((one["rule"], one["help"], one["html"]), []).append(f"{one['page']} at {one['look']}")
    for (rule, about, html), where in problems.items():
        print(f"{rule}: {about}\n    {html}\n    on {', '.join(where[:4])}{f' and {len(where) - 4} more' if len(where) > 4 else ''}")
    wanted = len(pages) * sum(map(len, LOOKS))
    print(f"{answer['checked']} of {wanted} checks finished. {len(problems)} kinds of problem in {len(pages)} pages")
    sys.exit(1 if problems or answer["checked"] != wanted else 0)


if __name__ == "__main__":
    main()
