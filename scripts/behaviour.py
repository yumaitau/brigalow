#!/usr/bin/env python3
"""Uses a few of Brigalow's pages in Chrome the way a person does, with a real mouse: the warning before a page locks, a page
that waits for a reviewer, and a folder that's still being sent when the session ends.

    BRIGALOW_UI_DIR=/tmp/pages cargo test -p brigalow-server --lib
    python3 scripts/behaviour.py /tmp/pages

It uses the sample pages that the tests write, answers for the server itself, and needs only Chrome. Each page has a clock
that this moves on, so a quarter of an hour takes a second.
"""
import fcntl
import http.server
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import traceback

from accessibility import CHROMES, KINDS, STATIC

# Short waits stay real, because the browser and htmx need them. Everything from a second up waits for `pass`.
CLOCK = """(() => {
  let now = Date.now(), last = 1e9;
  const jobs = new Map(), real = window.setTimeout.bind(window), clear = window.clearTimeout.bind(window);
  const add = (f, ms, every) => { jobs.set(++last, { f, at: now + ms, every }); return last; };
  Date.now = () => now;
  window.setTimeout = (f, ms = 0, ...rest) => ms < 1000 ? real(f, ms, ...rest) : add(f, ms);
  window.setInterval = (f, ms) => add(f, ms, ms);
  window.clearTimeout = window.clearInterval = id => jobs.delete(id) || clear(id);
  window.stopped = [];
  addEventListener('error', e => e instanceof ErrorEvent && stopped.push(e.message));
  addEventListener('unhandledrejection', e => stopped.push(String(e.reason)));
  window.pass = async seconds => {
    for (const end = now + seconds * 1000; now < end;) {
      const to = Math.min(now + 5000, end);
      for (;;) {
        const [id, job] = [...jobs].filter(([, j]) => j.at <= to).sort((a, b) => a[1].at - b[1].at)[0] ?? [];
        if (!id) break;
        now = Math.max(now, job.at);
        if (job.every) job.at += job.every; else jobs.delete(id);
        job.f();
      }
      now = to;
      await new Promise(done => real(done, 4));
    }
    // What was asked last has to come back.
    await new Promise(done => real(done, 80));
  };
})()"""


class Site:
    """Stands in for the server. `answers` is what it says to a method and path, and `asked` is what it was asked."""

    def __init__(self, folder):
        self.folder, self.answers, self.asked = folder, {}, []
        site = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def answer(self):
                body = self.rfile.read(int(self.headers.get("content-length") or 0))
                path = self.path.split("?")[0]
                name = pathlib.PurePosixPath(path).name
                if path.startswith("/static/"):
                    special = {"ui-sdk.css": "vendor/ui-sdk-core-*.css", "htmx.js": "vendor/htmx-*.js"}
                    file = next(STATIC.glob(special[name])) if name in special else STATIC / ("vendor/fonts" if "/fonts/" in path else "") / name
                    return self.reply(200, file.read_bytes(), KINDS.get(file.suffix)) if file.is_file() else self.reply(404)
                site.asked.append((self.command, path, self.headers.get("hx-request") == "true"))
                said = site.answers.get((self.command, path), 404)
                said = said(body) if callable(said) else said
                if isinstance(said, int):
                    return self.reply(said)
                if isinstance(said, dict):
                    return self.reply(200, json.dumps(said).encode(), "application/json")
                self.reply(200, said.encode(), "text/html; charset=utf-8")

            def reply(self, status, body=b"", kind=None):
                self.send_response(status)
                # The same rules as the real server, or a page could do something here that it can't do there.
                self.send_header("content-security-policy", "default-src 'none'; connect-src 'self'; font-src 'self'; img-src 'self'; style-src 'self'; script-src 'self'; form-action 'self'; base-uri 'none'")
                self.send_header("cache-control", "no-store")
                self.send_header("content-type", kind or "text/plain")
                if status != 204:
                    self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = answer

            def log_message(self, *_):
                pass

        class Server(http.server.ThreadingHTTPServer):
            daemon_threads = True

            def handle_error(self, *_):
                pass  # The browser closed a page before it had all of it.

        self.server = Server(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def page(self, name):
        return (self.folder / f"{name}.html").read_text()

    def count(self, method, path):
        return sum(1 for m, p, _ in self.asked if (m, p) == (method, path))


class Chrome:
    """One page in a browser of its own, which Chrome lets this control through two pipes."""

    def __init__(self, chrome, profile):
        ours, theirs = os.pipe(), os.pipe()
        # Chrome looks at 3 and 4, which one of these could already be.
        high = [fcntl.fcntl(fd, fcntl.F_DUPFD, 50) for fd in (ours[0], theirs[1])]

        def connect():
            os.dup2(high[0], 3)
            os.dup2(high[1], 4)

        self.browser = subprocess.Popen(
            [chrome, "--headless=new", "--remote-debugging-pipe", "--disable-gpu", "--no-first-run", "--window-size=1280,900", f"--user-data-dir={profile}", *(["--no-sandbox"] if os.environ.get("CI") else []), "about:blank"],
            preexec_fn=connect, pass_fds=(3, 4), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for fd in (ours[0], theirs[1], *high):
            os.close(fd)
        self.to, self.back = os.fdopen(ours[1], "wb"), os.fdopen(theirs[0], "rb")
        # A browser that never answers would otherwise keep this waiting for ever.
        self.limit = threading.Timer(90, self.browser.kill)
        self.limit.start()
        self.last, self.session, self.rest = 0, None, b""
        target = self.ask("Target.createTarget", url="about:blank")["targetId"]
        self.session = self.ask("Target.attachToTarget", targetId=target, flatten=True)["sessionId"]
        for domain in ("Page", "Runtime", "DOM"):
            self.ask(f"{domain}.enable")
        self.ask("Page.addScriptToEvaluateOnNewDocument", source=CLOCK)

    def ask(self, method, **params):
        self.last += 1
        sent = {"id": self.last, "method": method, "params": params, **({"sessionId": self.session} if self.session else {})}
        self.to.write(json.dumps(sent).encode() + b"\0")
        self.to.flush()
        while True:
            while b"\0" not in self.rest:
                more = os.read(self.back.fileno(), 1 << 20)
                if not more:
                    raise RuntimeError("Chrome stopped")
                self.rest += more
            one, self.rest = self.rest.split(b"\0", 1)
            one = json.loads(one)
            if one.get("id") == self.last:
                if "error" in one:
                    raise RuntimeError(f"{method}: {one['error']['message']}")
                return one["result"]

    def run(self, script):
        said = self.ask("Runtime.evaluate", expression=script, awaitPromise=True, returnByValue=True)
        if "exceptionDetails" in said:
            raise RuntimeError(f"{script}: {said['exceptionDetails'].get('exception', {}).get('description')}")
        return said["result"].get("value")

    def until(self, script):
        for _ in range(100):
            try:
                if value := self.run(script):
                    return value
            except RuntimeError as error:
                if "context" not in str(error) and "undefined" not in str(error):
                    raise
            time.sleep(0.05)
        raise AssertionError(f"never: {script}")

    def open(self, url):
        self.ask("Page.navigate", url=url)
        self.until(f"document.readyState === 'complete' && location.href === {json.dumps(url)}")

    def after(self, seconds):
        self.run(f"pass({seconds})")

    def middle(self, selector):
        return self.run(f"(() => {{ const b = document.querySelector({json.dumps(selector)}).getBoundingClientRect(); return [b.x + b.width / 2, b.y + b.height / 2]; }})()")

    def move(self, x, y):
        self.ask("Input.dispatchMouseEvent", type="mouseMoved", x=x, y=y)

    def press(self, selector):
        """Only the press. Whatever moved the mouse there is up to the test."""
        x, y = self.middle(selector)
        for kind in ("mousePressed", "mouseReleased"):
            self.ask("Input.dispatchMouseEvent", type=kind, x=x, y=y, button="left", clickCount=1)
        time.sleep(0.1)

    def type(self, text):
        self.ask("Input.insertText", text=text)

    def close(self):
        self.limit.cancel()
        self.browser.kill()
        self.browser.wait(30)


WARNING = "document.querySelector('[data-lock-warning]')"
REASON = "document.querySelector('#reject:popover-open textarea')?.value"
BUTTON = "[data-lock-warning] button"


def ends(html, attribute):
    return re.search(f'{attribute}="([^"]+)"', html)[1]


def opened(site, chrome, name, path=None):
    """Opens a sample page where the real one would be."""
    html = site.page(name)
    active = ends(html, "data-active")
    path = path or ends(html, "data-ask").removesuffix("/now")
    site.answers |= {("GET", path): html, ("GET", active): 204}
    chrome.open(f"http://127.0.0.1:{site.server.server_port}{path}")
    return path, active


def a_mouse_can_press_keep_it_open(site, chrome):
    path, active = opened(site, chrome, "script-review")
    chrome.move(600, 400)
    chrome.press("[popovertarget=reject]")
    chrome.type("Which computers is this for?")
    chrome.after(700)
    assert not chrome.run(f"{WARNING}.matches(':popover-open')"), "it warned too early"
    chrome.after(90)
    assert "about to lock" in chrome.run(f"{WARNING}.innerText")
    before = site.count("GET", active)
    x, y = chrome.middle(BUTTON)
    for step in range(1, 13):
        chrome.move(600 + (x - 600) * step / 12, 400 + (y - 400) * step / 12)
        assert chrome.run(f"{WARNING}.matches(':popover-open')"), f"gone after {step} of 12 moves, before the mouse was there"
    # Moving was enough. The server knows, and the warning says so.
    chrome.until(f"{WARNING}.innerText.includes('This page will stay open')")
    assert site.count("GET", active) == before + 1
    assert chrome.middle(BUTTON) == [x, y], "the button moved away from the mouse"
    chrome.after(60)
    assert chrome.run(f"{WARNING}.matches(':popover-open')"), "gone from under the mouse"
    chrome.press(BUTTON)
    assert not chrome.run(f"{WARNING}.matches(':popover-open')")
    assert chrome.run(REASON) == "Which computers is this for?", "the box for the reason closed"
    assert chrome.run("document.activeElement.id") == "reason"
    assert chrome.run("document.querySelector('[data-lock-aloud]').textContent") == "This page will stay open."


def pressing_it_at_once_closes_nothing(site, chrome):
    opened(site, chrome, "script-review")
    chrome.move(600, 400)
    chrome.press("[popovertarget=reject]")
    chrome.type("No")
    chrome.after(790)
    chrome.press(BUTTON)
    chrome.until(f"!{WARNING}.matches(':popover-open')")
    assert chrome.run(REASON) == "No", "the box for the reason closed"
    # Pressing beside the button, inside the warning, doesn't either.
    chrome.after(790)
    chrome.press("[data-lock-warning] p")
    assert chrome.run(REASON) == "No", "the box for the reason closed"
    # The list of filters stays open too.
    opened(site, chrome, "scripts-with-everything" if 'class="filter"' in site.page("scripts-with-everything") else "audit-log", "/list")
    chrome.run("document.querySelector('.filter').open = true")
    chrome.after(790)
    chrome.press(BUTTON)
    chrome.until(f"!{WARNING}.matches(':popover-open')")
    assert chrome.run("document.querySelector('.filter').open"), "the filters closed"


def holding_keep_it_open_closes_nothing(site, chrome):
    # If the server answers between mouse down and mouse up, the button is already gone when the click reaches window.
    opened(site, chrome, "scripts-with-everything" if 'class="filter"' in site.page("scripts-with-everything") else "audit-log", "/list")
    chrome.run("document.querySelector('.filter').open = true")
    chrome.after(790)
    x, y = chrome.middle(BUTTON)
    chrome.ask("Input.dispatchMouseEvent", type="mousePressed", x=x, y=y, button="left", clickCount=1)
    chrome.until(f"{WARNING}.innerText.includes('This page will stay open')")
    chrome.ask("Input.dispatchMouseEvent", type="mouseReleased", x=x, y=y, button="left", clickCount=1)
    chrome.until(f"!{WARNING}.matches(':popover-open')")
    assert chrome.run("document.querySelector('.filter').open"), "the filters closed"


def the_warning_goes_by_itself_and_only_when_the_server_agrees(site, chrome):
    _, active = opened(site, chrome, "script-review")
    chrome.move(600, 400)
    chrome.after(790)
    site.answers["GET", active] = 503
    chrome.move(610, 410)
    time.sleep(0.2)
    assert "about to lock" in chrome.run(f"{WARNING}.innerText"), "the server never said that it stays open"
    site.answers["GET", active] = 204
    chrome.after(12)
    chrome.until(f"{WARNING}.innerText.includes('will stay open')")
    chrome.after(8)
    assert not chrome.run(f"{WARNING}.matches(':popover-open')"), "it's still there"


def folders_lock_like_any_page(site, chrome):
    path, active = opened(site, chrome, "folders", "/folders")
    chrome.after(5)
    chrome.move(600, 400)
    chrome.after(40)
    assert (("GET", active, False)) in site.asked, "using the page didn't count"
    chrome.after(790)
    assert "about to lock" in chrome.run(f"{WARNING}.innerText")
    site.answers["GET", active] = 401
    before = site.count("GET", path)
    site.answers["GET", path] = "<title>Signed out</title>"
    chrome.run("void pass(130)")
    chrome.until("document.title === 'Signed out'")
    assert site.count("GET", path) == before + 1


def a_waiting_folder_shows_the_decision(site, chrome):
    path, active = opened(site, chrome, "folder-review")
    site.answers["GET", f"{path}/now"] = ends(site.page("folder-review"), "data-now")
    site.asked.clear()
    # Nobody touches it. 200 pages like this ask fewer than two questions a second between them.
    chrome.after(890)
    asks = [hx for _, p, hx in site.asked if p == f"{path}/now"]
    assert 5 <= len(asks) <= 12, len(asks)
    assert all(hx for _, _, hx in site.asked), "a page that asks by itself counts as use"
    assert site.count("GET", path) == 0, "it got the whole page, and nothing had changed"
    opened(site, chrome, "folder-review")
    site.answers["GET", f"{path}/now"] = "3 0 0 3 0 0"
    site.answers["GET", path] = site.page("folder-finished")
    chrome.run("window.link = document.querySelector('#files a[href*=show]'); link.focus()")
    chrome.after(40)
    chrome.until("document.querySelector('#now-heading').textContent.startsWith('Finished')")
    chrome.until("document.querySelector('[data-news-aloud]').textContent.startsWith('Finished')")
    assert chrome.run("document.activeElement === link"), "the page took somebody away from where they were"
    # It's finished, so it has nothing more to ask.
    site.asked.clear()
    chrome.after(300)
    assert not site.count("GET", f"{path}/now")


def a_waiting_file_never_loses_what_somebody_typed(site, chrome):
    path, _ = opened(site, chrome, "script-own")
    site.answers["GET", f"{path}/now"] = "signed 1"
    chrome.move(600, 400)
    chrome.run("document.querySelector('[popovertarget=withdraw]').scrollIntoView({ block: 'center' })")
    chrome.press("[popovertarget=withdraw]")
    chrome.type("Wrong server")
    site.answers["GET", path] = site.page("script-signed")
    chrome.after(40)
    chrome.until("document.querySelector('[data-news]').innerText.includes('There’s news about this file')")
    typed = "document.querySelector('#withdraw:popover-open textarea')?.value"
    assert chrome.run(typed) == "Wrong server"
    # It says so once, and then waits for them.
    site.asked.clear()
    chrome.after(300)
    assert not site.count("GET", path) and chrome.run(typed) == "Wrong server"
    chrome.press("[data-news] button")
    chrome.until("document.querySelector('#result-heading').textContent.includes('ready')")
    assert not chrome.run("document.querySelector('[data-news]:popover-open, #withdraw')")


def a_waiting_file_says_what_changed(site, chrome):
    path, _ = opened(site, chrome, "script-own")
    site.answers["GET", f"{path}/now"] = "signed 1"
    site.answers["GET", path] = site.page("script-signed")
    # A screen reader only hears about a change inside something that was there before.
    chrome.run("window.part = document.querySelector('[data-outcome] [role=status]'); window.line = document.querySelector('.source code')")
    chrome.after(40)
    chrome.until("document.querySelector('#result-heading').textContent.includes('ready')")
    assert chrome.run("part.isConnected && part.contains(document.querySelector('#result-heading'))"), "nobody hears it"
    assert chrome.run("line.isConnected"), "the line somebody was reading was replaced"
    # Somebody who's about to decide chooses when.
    path, active = opened(site, chrome, "script-review")
    site.answers["GET", path] = site.page("script-signed")
    chrome.after(40)
    chrome.until("document.querySelector('[data-news]').innerText.includes('Nothing on this page changes until you look')")
    assert chrome.run("!!document.querySelector('.decide')")
    # Once it can't ask any more, it says so, with the way back.
    opened(site, chrome, "script-own")
    site.answers["GET", f"{path}/now"] = 401
    chrome.after(40)
    chrome.until("document.querySelector('[data-news]').innerText.includes('stopped updating')")
    assert chrome.run("document.querySelector('[data-news] a').pathname") == path


def a_folder_carries_on_after_the_session_ends(site, chrome):
    html = site.page("folders")
    folder = ends(html, "data-folder")
    path, active = opened(site, chrome, "folders", folder)
    made = f"{folder}/00000000-0000-0000-0000-000000000021"
    sent = []

    def file(body):
        sent.append(body)
        return {"result": "sent"} if len(sent) <= 2 else 401

    site.answers |= {("POST", folder): {"id": made.rsplit("/", 1)[1]}, ("POST", f"{made}/files"): file}
    with tempfile.TemporaryDirectory() as place:
        tools = pathlib.Path(place, "Contoso.Tools")
        tools.mkdir()
        for name in ("One", "Two", "Three", "Four"):
            (tools / f"{name}.ps1").write_text(f"Write-Output '{name}'\n")
        root = chrome.ask("DOM.getDocument")["root"]["nodeId"]
        node = chrome.ask("DOM.querySelector", nodeId=root, selector="#folder")["nodeId"]
        chrome.ask("DOM.setFileInputFiles", nodeId=node, files=[str(tools)])
        chrome.until("!document.querySelector('form[data-folder] button').disabled")
        chrome.run("document.querySelector('form[data-folder]').requestSubmit()")
        chrome.until("document.querySelector('[data-progress]').dataset.tone === 'bad'")
    said = chrome.run("document.querySelector('[data-says]').textContent")
    for part in ("signed out", "Sent 2 of 4 files", "Nothing you sent is lost", "Sign in again, then choose the same folder", "It carries on where it stopped"):
        assert part in said, said
    link = "document.querySelector('form [data-open]')"
    assert chrome.run(f"{link}.checkVisibility() && {link}.textContent") == "Sign in and carry on"
    assert chrome.run(f"{link}.pathname") == made
    # This page can't send any more, so it doesn't offer to.
    assert chrome.run("document.querySelector('#folder').disabled")


TESTS = (
    a_mouse_can_press_keep_it_open,
    pressing_it_at_once_closes_nothing,
    holding_keep_it_open_closes_nothing,
    the_warning_goes_by_itself_and_only_when_the_server_agrees,
    folders_lock_like_any_page,
    a_waiting_folder_shows_the_decision,
    a_waiting_file_never_loses_what_somebody_typed,
    a_waiting_file_says_what_changed,
    a_folder_carries_on_after_the_session_ends,
)


def main():
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    folder = pathlib.Path(sys.argv[1])
    if not (folder / "script-review.html").is_file():
        raise SystemExit(f"No pages in {folder}. Run the tests first, with BRIGALOW_UI_DIR set to it")
    chrome = os.environ.get("CHROME") or next((c for c in CHROMES if shutil.which(c)), None)
    if not chrome:
        raise SystemExit("This needs Chrome. Set CHROME to where it is")

    def one(test):
        site = Site(folder)
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as profile:
            page = Chrome(chrome, profile)
            try:
                test(site, page)
                errors = page.run("window.stopped ?? []")
                assert not errors, f"a script stopped: {errors}"
            except Exception as error:
                last = traceback.extract_tb(error.__traceback__)
                line = next((f.lineno for f in reversed(last) if f.name == test.__name__), 0)
                return f"{type(error).__name__} at line {line}: {error}"
            finally:
                page.close()

    wanted = [t for t in TESTS if len(sys.argv) < 3 or t.__name__ in sys.argv[2:]]
    failed = 0
    # One browser at a time, so that it's kind to a busy computer.
    for test in wanted:
        problem = one(test)
        failed += bool(problem)
        print(f"{'FAILED' if problem else 'ok'}  {test.__name__.replace('_', ' ')}{f': {problem}' if problem else ''}", flush=True)
    sys.exit(failed > 0)


if __name__ == "__main__":
    main()
