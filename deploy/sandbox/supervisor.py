#!/usr/bin/env python3
"""One-shot PowerShell scan supervisor.

Accepts exactly one authenticated script, gathers evidence, returns a report and exits. It reports
what happened; Brigalow decides what that means. Static checks and antivirus finish before the
sample runs, and the sample runs as a different, unprivileged user that cannot read this process.

It can also look again at many files that are already signed. It only reads those, and never runs one.
"""
import base64
import hashlib
import hmac
import http.server
import json
import os
import re
import shutil
import signal
import subprocess
import threading
import time

PORT = 8088
RUN_SECONDS = max(1, int(os.environ.get("SANDBOX_RUN_SECONDS", "45")))
IDLE_SECONDS = 900
SAMPLE_UID = 20001
TOKEN = os.environ.pop("SANDBOX_TOKEN", "")
HOME = "/home/sample"
# Office files with macros, and Windows programs. Linux can't open or run them, so they're only scanned for
# malware here: Brigalow reads what it can itself, and a person always decides.
SCRIPTS = (".ps1", ".psm1", ".psd1", ".ps1xml")
MACROS = (".docm", ".dotm", ".xlsm", ".xltm", ".xlam", ".pptm", ".potm", ".ppam", ".ppsm")
PROGRAMS = (".exe", ".dll", ".ocx", ".msi")
MAX_BYTES = 20 * 1_048_576  # Brigalow enforces the same limits.
MAX_PROGRAM_BYTES = 50 * 1_048_576
# How much analyse.ps1 says about the files that a script starts. Raise it when it says more, together with STARTS in
# needs.rs, and Brigalow has older files read again. 1 was before version 1.102, which added Start-Process and jobs.
STARTS = 2
# Files PowerShell and .NET create for themselves on every start.
NOISE = re.compile(
    r"^(/dev/|/proc/|/home/sample/\.(cache|local|config|dotnet)(/|$)|/tmp/(\.dotnet|clr-debug-pipe|dotnet-diagnostic|CoreFxPipe|"
    r"__PSScriptPolicyTest_|\.NETCoreApp)|/tmp/[a-z0-9]{8}\.[a-z0-9]{3}\.ps(m?)1$)"
)
CLEAN_ENV = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": HOME, "LANG": "C.UTF-8", "TERM": "dumb",
             "POWERSHELL_TELEMETRY_OPTOUT": "1", "DOTNET_CLI_TELEMETRY_OPTOUT": "1", "POWERSHELL_UPDATECHECK": "Off"}


# ClamAV calls a file it skipped for size "OK". Set its limits well above ours, and report anything
# that still exceeds one instead of trusting it.
SCAN_LIMITS = ["--max-filesize=100M", "--max-scansize=400M", "--max-scantime=140000", "--alert-exceeds-max=yes"]


def signatures():
    """Which list of malware this has."""
    version = subprocess.run(["clamscan", "--version"], capture_output=True, text=True, timeout=30).stdout.strip()
    return version[:120] or "ClamAV"


def antivirus(path):
    result = subprocess.run(["clamscan", "--no-summary", "--stdout", *SCAN_LIMITS, path], capture_output=True, text=True, timeout=150)
    match = re.search(r": (.+) FOUND\s*$", result.stdout, re.MULTILINE)
    found = match.group(1).strip()[:200] if match else None
    # Not malware, but not checked in full either. Say it didn't finish.
    skipped = bool(found and found.startswith("Heuristics.Limits.Exceeded"))
    # Exit code 1 means malware was found; if output did not name a signature, fail closed as incomplete.
    completed = not skipped and ((result.returncode == 0 and not found) or (result.returncode == 1 and bool(found)))
    return {"engine": signatures(), "completed": completed,
            "infected": None if skipped else found}


def which_rules():
    """Which rules these are, so Brigalow can keep that with what they said."""
    with open("/sandbox/analyse.ps1", "rb") as f:
        return {"id": hashlib.sha256(f.read()).hexdigest()[:12], "starts": STARTS}


def static(path):
    result = subprocess.run(["pwsh", "-NoLogo", "-NoProfile", "-NonInteractive", "-File", "/sandbox/analyse.ps1", path],
                            capture_output=True, text=True, timeout=90, env=dict(CLEAN_ENV, HOME="/root"))
    if result.returncode:
        raise RuntimeError("static analysis failed")
    value = json.loads(result.stdout)
    return value["findings"][:200], sorted(set(value["unknown"]))[:200], sorted(set(value["reads"]))[:200]


def events(trace):
    """Reduce a syscall trace to behaviour a reviewer can act on.

    Brigalow takes 500 things. Connections, programs and files each have places of their own, so a script can't push one
    off the end by doing hundreds of another. Whatever doesn't fit is counted."""
    kinds, seen, started, more = {"process": [], "network": [], "file": []}, set(), False, 0
    folders = {}

    def add(kind, detail):
        nonlocal more
        detail = detail[:300]
        if (kind, detail) in seen:
            return
        if len(seen) < 100_000:
            seen.add((kind, detail))
        into, room = kinds["file" if kind.startswith("file") else kind], True
        if kind.startswith("file"):
            # A hundred in one folder say enough. One somewhere else still needs a place.
            folder = detail.rpartition("/")[0]
            folders[folder] = folders.get(folder, 0) + 1
            room = folders[folder] <= 100
        if room and len(into) < 499:
            into.append({"kind": kind, "detail": detail})
        else:
            more += 1

    with open(trace, errors="replace") as lines:
        for line in lines:
            if "= -1 ENOENT" in line and "connect(" not in line and "sendto(" not in line:
                continue
            if match := re.search(
                r'execve(?:at)?\((?:[^"]*, )?"((?:[^"\\]|\\.)*)"(?:\.\.\.)?, \[((?:"(?:[^"\\]|\\.)*"(?:\.\.\.)?(?:, )?)*(?:\.\.\.)?)\]',
                line,
            ):
                # setpriv, prlimit and pwsh are our own launch chain; the sample starts after pwsh.
                if started:
                    add("process", " ".join(re.findall(r'"((?:[^"\\]|\\.)*)"', match.group(2))) or match.group(1))
                started = started or (match.group(1).endswith("/pwsh") and line.rstrip().endswith("= 0"))
            elif started and "execve" in line:
                # Whatever it is, never let a program start without saying so.
                add("process", line.strip())
            elif match := re.search(r"(?:connect|sendto)\(.*?sin6?_port=htons\((\d+)\).*?\"([0-9a-fA-F:.]+)\"", line):
                port, address = match.groups()
                add("network", "DNS lookup" if port == "53" else f"{address} port {port}")
            elif match := re.search(r'(?:openat2?|creat)\([^"]*"([^"]+)", (?:[^,]*flags=)?([A-Z_|]+)', line):
                path, flags = match.groups()
                if re.search(r"O_(WRONLY|RDWR|CREAT|TRUNC)", flags) and not NOISE.match(path):
                    add("file_write", path)
            elif match := re.search(r'(?:unlink|unlinkat|rmdir)\([^"]*"([^"]+)"', line):
                if not NOISE.match(match.group(1)):
                    add("file_delete", match.group(1))
            elif match := re.search(r'rename(?:at2?)?\([^"]*"([^"]+)"[^"]*"([^"]+)"', line):
                if not NOISE.match(match.group(2)):
                    add("file_write", match.group(2))
    places = {kind: min(len(all_), 166) for kind, all_ in kinds.items()}
    for kind, all_ in kinds.items():
        # What one kind doesn't need, the others can have.
        places[kind] += min(len(all_) - places[kind], 499 - sum(places.values()))
    found = [event for kind, all_ in kinds.items() for event in all_[: places[kind]]]
    more += sum(map(len, kinds.values())) - len(found)
    if more:
        found.append({"kind": "file_write", "detail": f"{more} more things, which didn't fit in the report"})
    return found, started


def detonate(content, suffix):
    if suffix in (".psd1", ".ps1xml"):
        # Data files are parsed, never run. A formatting file's code only runs when PowerShell shows something.
        return {"completed": True, "timed_out": False, "exit_code": 0, "events": []}
    work = "/work"
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work, mode=0o755, exist_ok=True)
    sample = f"{work}/sample{suffix}"
    with open(sample, "wb") as f:
        f.write(content)
    os.chmod(sample, 0o444)
    shutil.rmtree(HOME, ignore_errors=True)
    os.makedirs(HOME, mode=0o700)
    os.chown(HOME, SAMPLE_UID, SAMPLE_UID)
    trace = "/run/trace"
    run = ["-File", sample] if suffix == ".ps1" else ["-Command", f"Import-Module {sample} -ErrorAction Stop"]
    # strace attaches while its child is still root, then setpriv drops everything. Tracing therefore
    # needs no extra container capability, and the sample cannot signal or read its tracer.
    drop = ["setpriv", "--reuid", str(SAMPLE_UID), "--regid", str(SAMPLE_UID), "--clear-groups", "--no-new-privs",
            "--inh-caps=-all", "--bounding-set=-all"]
    limits = ["prlimit", "--nproc=256", "--fsize=52428800", "--nofile=2048"]
    command = ["strace", "-f", "-qq", "-s", "300", "-o", trace,
               "-e", "trace=execve,execveat,connect,sendto,openat,openat2,creat,unlink,unlinkat,rmdir,rename,renameat,renameat2",
               *drop, *limits, "pwsh", "-NoLogo", "-NoProfile", "-NonInteractive", *run]
    process = subprocess.Popen(command, cwd=HOME, env=CLEAN_ENV, stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    timed_out, code = False, None
    try:
        try:
            code = process.wait(timeout=RUN_SECONDS)
        except subprocess.TimeoutExpired:
            timed_out, code = True, None
    finally:
        # Nothing owned by the sample may outlive the observation window.
        subprocess.run(["pkill", "-KILL", "-U", str(SAMPLE_UID)], check=False)
        if process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass
    try:
        found, started = events(trace)
    finally:
        try:
            os.unlink(trace)
        except OSError:
            pass
    return {"completed": started and not timed_out and code is not None and code >= 0,
            "timed_out": timed_out, "exit_code": code, "events": found}


def scan(request):
    if not isinstance(request, dict) or request.get("version") != 1:
        raise ValueError("version")
    name, nonce, raw = request.get("name"), request.get("nonce"), request.get("content")
    if (not isinstance(name, str) or not isinstance(nonce, str) or not isinstance(raw, str)
            or not 0 < len(name) <= 256 or "\x00" in name
            or not 0 < len(nonce) <= 256):
        raise ValueError("input")
    suffix = os.path.splitext(name)[1].lower()
    most = MAX_PROGRAM_BYTES if suffix in PROGRAMS else MAX_BYTES
    if suffix not in (*SCRIPTS, *MACROS, *PROGRAMS) or len(raw) > most * 4 // 3 + 8:
        raise ValueError("input")
    content = base64.b64decode(raw, validate=True)
    if not 0 < len(content) <= most:
        raise ValueError("input")
    shutil.rmtree("/evidence", ignore_errors=True)
    os.makedirs("/evidence", mode=0o700, exist_ok=True)
    path = "/evidence/sample" + suffix
    with open(path, "wb") as f:
        f.write(content)
    report = {"version": 1, "nonce": nonce, "sha256": hashlib.sha256(content).hexdigest(),
              "antivirus": antivirus(path)}
    # A server from before 1.103 doesn't ask, and wouldn't know what this is.
    if request.get("rules") is True:
        report["rules"] = which_rules()
    if suffix in MACROS + PROGRAMS:
        report["findings"] = []
        report["detonation"] = {"completed": False, "timed_out": False, "exit_code": None, "events": [], "not_exercised": []}
        return report
    report["findings"], unknown, reads = static(path)
    if not report["antivirus"]["completed"] or report["antivirus"]["infected"] or any(f["severity"] == "high" for f in report["findings"]):
        # Already failed AV or blocked. Running it would add risk and no new answer.
        report["detonation"] = {"completed": False, "timed_out": False, "exit_code": None, "events": []}
    else:
        report["detonation"] = detonate(content, suffix)
    report["detonation"]["not_exercised"] = unknown
    report["detonation"]["windows_reads"] = reads
    return report


MOST_FILES = 200


def verdicts(output):
    """What clamscan said about each file: None if it's clean, or what it found. A file it couldn't finish is left out."""
    said = {}
    for line in output.splitlines():
        path, _, rest = line.rpartition(": ")
        name = os.path.basename(path)
        if rest == "OK":
            said.setdefault(name, None)
        elif rest.endswith(" FOUND"):
            found = rest[: -len(" FOUND")].strip()[:200]
            # Not malware, but not checked in full either.
            if not found.startswith("Heuristics.Limits.Exceeded"):
                said[name] = found
            elif not said.get(name):
                said[name] = False
    return {name: found for name, found in said.items() if found is not False}


def rules(folder):
    """What the code rules say about each script. One that takes too long, and any after it, are left out."""
    with open("/run/again", "w+") as out:
        try:
            subprocess.run(["pwsh", "-NoLogo", "-NoProfile", "-NonInteractive", "-File", "/sandbox/again.ps1", folder],
                           stdout=out, stderr=subprocess.DEVNULL, timeout=110, env=dict(CLEAN_ENV, HOME="/root"))
        except subprocess.TimeoutExpired:
            print("some scripts took too long to read again", flush=True)
        out.seek(0)
        said = {}
        for line in out:
            name, _, answer = line.partition("\t")
            try:
                said[name] = json.loads(answer)
            except ValueError:
                continue  # Cut off part of the way through.
        return said


def again(request):
    """Looks again at files that are already signed. Nothing here runs any of them."""
    if not isinstance(request, dict) or request.get("version") != 1:
        raise ValueError("version")
    nonce, files = request.get("nonce"), request.get("files")
    if not isinstance(nonce, str) or not 0 < len(nonce) <= 256 or not isinstance(files, list) or not 0 < len(files) <= MOST_FILES:
        raise ValueError("input")
    folder = "/evidence/again"
    shutil.rmtree("/evidence", ignore_errors=True)
    os.makedirs(folder, mode=0o700)
    kept, total = {}, 0
    for number, file in enumerate(files):
        if not isinstance(file, dict) or not all(isinstance(file.get(part), str) for part in ("id", "name", "content")):
            raise ValueError("input")
        suffix = os.path.splitext(file["name"])[1].lower()
        content = base64.b64decode(file["content"], validate=True)
        total += len(content)
        if suffix not in (*SCRIPTS, *MACROS, *PROGRAMS) or not content or total > MAX_PROGRAM_BYTES:
            raise ValueError("input")
        name = f"{number:04d}{suffix}"
        with open(f"{folder}/{name}", "wb") as f:
            f.write(content)
        kept[name] = (file["id"], hashlib.sha256(content).hexdigest(), suffix in SCRIPTS)
    scanned = subprocess.run(["clamscan", "--no-summary", "--stdout", *SCAN_LIMITS, folder], capture_output=True, text=True, timeout=150)
    clean = verdicts(scanned.stdout)
    read = rules(folder) if any(script for _, _, script in kept.values()) else {}
    ours = which_rules()
    kit = f"rules {ours['id']}, {signatures()}"
    out = []
    for name, (key, digest, script) in kept.items():
        said = read.get(name, {})
        out.append({"id": key, "sha256": digest, "completed": name in clean and (not script or name in read), "infected": clean.get(name),
                    "findings": said.get("findings", [])[:200], "not_exercised": sorted(set(said.get("unknown", [])))[:200],
                    "windows_reads": sorted(set(said.get("reads", [])))[:200]})
    answer = {"version": 1, "nonce": nonce, "kit": kit, "files": out}
    return {**answer, "rules": ours} if request.get("rules") is True else answer


class Handler(http.server.BaseHTTPRequestHandler):
    used = threading.Lock()

    def log_message(self, *_):
        pass

    def reply(self, status, value):
        body = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.reply(200 if self.path == "/healthz" else 404, {})

    def do_POST(self):
        given = self.headers.get("authorization", "")
        work = {"/scan": scan, "/again": again}.get(self.path)
        if not TOKEN or not work or not hmac.compare_digest(given.encode(), f"Bearer {TOKEN}".encode()):
            return self.reply(404, {})
        try:
            size = int(self.headers.get("content-length", "0"))
        except ValueError:
            return self.reply(400, {})
        # Many files need room for their names too.
        if not 0 < size <= MAX_PROGRAM_BYTES * 4 // 3 + 262_144:
            return self.reply(413, {})
        reusable = os.environ.get("SANDBOX_REUSABLE") == "1"
        if not Handler.used.acquire(blocking=reusable):
            return self.reply(409, {})
        try:
            body = self.rfile.read(size)
            if len(body) != size:
                return self.reply(400, {})
            self.reply(200, work(json.loads(body)))
        except Exception as error:  # Any failure is reported as a failure, never as clean.
            print("scan failed:", type(error).__name__, flush=True)
            self.reply(500, {"error": "scan_failed"})
        finally:
            if reusable:
                Handler.used.release()
            else:
                threading.Thread(target=self.server.shutdown, daemon=True).start()


if __name__ == "__main__":
    if len(TOKEN) < 32:
        raise SystemExit("SANDBOX_TOKEN must be at least 32 characters")
    if os.environ.get("SANDBOX_REUSABLE") != "1":
        threading.Thread(target=lambda: (time.sleep(IDLE_SECONDS), os._exit(0)), daemon=True).start()
    http.server.ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
    # It has answered, and won't answer again. The container stops when this does, which on a busy computer could cut
    # the answer off before it was read.
    time.sleep(2)
