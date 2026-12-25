#!/usr/bin/env python3
"""AT-SCR-06: sandbox behaviour, one fresh container per sample, as in production. About 30 seconds."""
import argparse
import base64
import concurrent.futures
import io
import json
import pathlib
import secrets
import subprocess
import tarfile
import time
import uuid
import zipfile

parser = argparse.ArgumentParser()
parser.add_argument("--context", required=True)
args = parser.parse_args()
here = pathlib.Path(__file__).resolve().parent
tag = "brigalow-sandbox-test:" + secrets.token_hex(4)
CLIENT = """import json,sys,urllib.request
r=urllib.request.Request('http://127.0.0.1:8088/scan',data=sys.stdin.buffer.read(),headers={'authorization':'Bearer '+sys.argv[1]})
report=urllib.request.urlopen(r,timeout=230).read().decode()
# The sandbox stops as soon as it has answered, so this has to come from in here.
print(json.dumps({"report":json.loads(report),"memory":int(open('/sys/fs/cgroup/memory.peak').read())}))"""
# Assembled at run time: endpoint protection on developer machines quarantines the literal string.
EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-" + "ANTIVIRUS-TEST-FILE!$H+H*"


def workbook(text):
    """An Office file is a zip. Only the malware scan looks inside one here."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("xl/vbaProject.bin", text)
    return out.getvalue()


SAMPLES = {
    "clean": 'Write-Output "Hello $(1 + 1)"\n',
    "behaviour": '$c = New-Object System.Net.Sockets.TcpClient\ntry { $c.Connect("203.0.113.9", 4444) } catch {}\nSet-Content /tmp/dropped.txt x\n& /bin/uname -a\nRemove-Item /tmp/dropped.txt\n',
    "hang": "Start-Sleep -Seconds 600\n",
    "snoop": "if (Get-Content /proc/1/environ -ErrorAction Ignore) { exit 77 }\nif (Get-ChildItem /evidence -ErrorAction Ignore) { exit 78 }\nif (Get-Content /sandbox/supervisor.py -ErrorAction Ignore) { exit 79 }\nGet-Process python3 -ErrorAction Ignore | Stop-Process -ErrorAction Ignore\n",
    "eicar": EICAR,
    # 200 small findings used to push a serious one off the end of the list.
    "padded": "\n".join(f"Remove-Item 'C:\\Temp\\{i}' ; Stop-Thing{i} ; $x.Kill{i}()" for i in range(400)) + "\n# mimikatz\n",
    # Close to the 20 MB limit: one long embedded file, and a great many short lines.
    "payload": "$data = '" + "QUJD" * 4_700_000 + "'\nWrite-Output $data.Length\n",
    "lines": "$n = 0\nif ($n) {\n" + "Write-Output 'line of a very long script'\n" * 440_000 + "}\n",
    "Demo.types.ps1xml": "<Types><Type><Members><ScriptProperty><Name>A</Name>\n<GetScriptBlock>Set-Content /tmp/dropped.txt x</GetScriptBlock></ScriptProperty></Members></Type></Types>\n",
    "macros.xlsm": workbook("nothing harmful"),
    "infected.docm": workbook(EICAR),
    # Close to the 50 MB limit for programs. Random data takes the longest to scan.
    "big.exe": b"MZ" + secrets.token_bytes(49 * 1_048_576),
    "infected.msi": EICAR,
    "infected.ocx": EICAR,
}


# What scanner.rs asks Azure for.
MEMORY = "4g"


def docker(*command, **kwargs):
    return subprocess.run(["docker", "--context", args.context, *command], check=True, capture_output=True, **kwargs).stdout


def scan(name):
    token, container = secrets.token_hex(24), "brigalow-sandbox-test-" + secrets.token_hex(6)
    docker("run", "-d", "--name", container, "--network", "none", "--memory", MEMORY, "-e", "SANDBOX_TOKEN=" + token, "-e", "SANDBOX_RUN_SECONDS=8", tag)
    try:
        content = SAMPLES[name] if isinstance(SAMPLES[name], bytes) else SAMPLES[name].encode()
        body = {"version": 1, "nonce": str(uuid.uuid4()), "name": name if "." in name else name + ".ps1", "content": base64.b64encode(content).decode()}
        docker("exec", container, "python3", "-c", "import time,socket\nfor _ in range(100):\n try: socket.create_connection(('127.0.0.1',8088),1); break\n except OSError: time.sleep(.1)")
        answer = json.loads(docker("exec", "-i", container, "python3", "-I", "-c", CLIENT, token, input=json.dumps(body).encode()))
        report = answer["report"]
        assert report["nonce"] == body["nonce"] and report["antivirus"]["completed"], name
        print(f"{name}: used up to {answer['memory'] / 2**30:.1f} GB of {MEMORY}")
        return report
    finally:
        docker("rm", "-f", container)


def look_again():
    """Many signed files in one container. None of them is run."""
    token, container = secrets.token_hex(24), "brigalow-sandbox-test-" + secrets.token_hex(6)
    docker("run", "-d", "--name", container, "--network", "none", "--memory", MEMORY, "-e", "SANDBOX_TOKEN=" + token, tag)
    try:
        files = [(f"clean-{n}", f"Get-{n}.ps1", f"Write-Output {n}\n") for n in range(120)]
        files += [("runs", "a.ps1", "Set-Content /tmp/ran.txt x\n"), ("eicar", "b.xlsm", EICAR), ("unknown", "c.ps1", "Get-ADObject x\n"), ("reads", "d.psm1", "Get-Service\n"), ("program", "e.exe", "MZ"),
                  ("layout", "f.ps1xml", "<a>\n<ScriptBlock>Stop-Computer</ScriptBlock></a>\n")]
        body = {"version": 1, "nonce": str(uuid.uuid4()), "files": [{"id": key, "name": name, "content": base64.b64encode(text.encode()).decode()} for key, name, text in files]}
        docker("exec", container, "python3", "-c", "import time,socket\nfor _ in range(100):\n try: socket.create_connection(('127.0.0.1',8088),1); break\n except OSError: time.sleep(.1)")
        started = time.monotonic()
        answer = json.loads(docker("exec", "-i", container, "python3", "-I", "-c", CLIENT.replace("/scan", "/again"), token, input=json.dumps(body).encode()))["report"]
        print(f"looked again at {len(files)} files in {time.monotonic() - started:.0f} seconds")
        said = {f["id"]: f for f in answer["files"]}
        assert answer["nonce"] == body["nonce"] and answer["kit"].startswith("rules ") and "ClamAV" in answer["kit"], answer["kit"]
        assert len(said) == len(files) and all(f["completed"] for f in said.values()), [f for f in said.values() if not f["completed"]][:2]
        assert all(not said[f"clean-{n}"]["findings"] and not said[f"clean-{n}"]["infected"] for n in range(120))
        assert said["runs"]["findings"][0]["severity"] == "medium" and said["eicar"]["infected"] and not said["program"]["infected"]
        assert said["layout"]["findings"][0]["line"] == 2, said["layout"]
        assert said["unknown"]["not_exercised"] == ["Get-ADObject"] and said["reads"]["windows_reads"] == ["Get-Service"]
        assert "ran.txt" not in docker("logs", container).decode()
    finally:
        docker("rm", "-f", container)


docker("build", "-t", tag, str(here))
try:
    kit = io.BytesIO()
    with tarfile.open(fileobj=kit, mode="w") as files:
        for part in ("test_rules.ps1", "samples"):
            files.add(here / part, part)
    rules = docker("run", "--rm", "-i", "--network", "none", "--entrypoint", "sh", tag, "-c", "tar -x -C /sandbox && pwsh -NoLogo -NoProfile -File /sandbox/test_rules.ps1",
                   input=kit.getvalue()).decode()
    print(rules.strip())
    look_again()
    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        reports = dict(zip(SAMPLES, pool.map(scan, SAMPLES)))
    run = {name: report["detonation"] for name, report in reports.items()}
    assert run["clean"] == {"completed": True, "timed_out": False, "exit_code": 0, "events": [], "not_exercised": [], "windows_reads": []}, run["clean"]
    kinds = {(e["kind"], e["detail"]) for e in run["behaviour"]["events"]}
    assert {("file_write", "/tmp/dropped.txt"), ("file_delete", "/tmp/dropped.txt"), ("process", "/bin/uname -a")} <= kinds, kinds
    assert any(k == "network" and "203.0.113.9" in d for k, d in kinds), kinds
    assert run["hang"]["timed_out"] and not run["hang"]["completed"]
    assert run["snoop"]["completed"] and run["snoop"]["exit_code"] == 0, "sample reached supervisor state"
    assert reports["eicar"]["antivirus"]["infected"] and not run["eicar"]["completed"]
    padded = reports["padded"]["findings"]
    assert len(padded) <= 200 and padded[0]["rule"] == "credential-theft" and padded[-1]["rule"] == "more-findings", padded[:2]
    # Reading 440,000 commands takes longer than this test lets a sample run. That's reported, not hidden.
    assert run["payload"]["completed"] and not reports["payload"]["findings"], reports["payload"]["findings"][:2]
    assert not reports["lines"]["findings"] and (run["lines"]["completed"] or run["lines"]["timed_out"]), run["lines"]
    # The code in a formatting file is read, and never run.
    layout = reports["Demo.types.ps1xml"]
    assert [(f["severity"], f["line"]) for f in layout["findings"]] == [("medium", 2)] and not run["Demo.types.ps1xml"]["events"], layout
    # Macros are never run, and the sandbox never says they were.
    assert not reports["macros.xlsm"]["antivirus"]["infected"] and not run["macros.xlsm"]["completed"] and not run["macros.xlsm"]["events"], reports["macros.xlsm"]
    assert reports["infected.docm"]["antivirus"]["infected"], "malware inside an Office file was missed"
    # Nor are programs.
    assert not reports["big.exe"]["antivirus"]["infected"] and not run["big.exe"]["completed"] and not run["big.exe"]["events"], reports["big.exe"]
    for name in ("infected.msi", "infected.ocx"):
        assert reports[name]["antivirus"]["infected"] and not run[name]["completed"], name
    print("AT-SCR-06: sandbox evidence, timeout, isolation and malware detection verified")
finally:
    docker("rmi", "-f", tag)
