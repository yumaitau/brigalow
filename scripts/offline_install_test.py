#!/usr/bin/env python3
"""AT-OPS-07: installs Brigalow with Docker from the folder that offline.py makes, with no internet access, then backs it up,
loses the database and restores it. It follows deploy/production/README.md.

Only for a Linux computer you can throw away, such as a GitHub runner: it changes the firewall, and needs sudo.
  python3 scripts/offline_install_test.py --context default
SoftHSM stands in for the HSM maker's module. It proves the steps, and nothing about a real HSM.
"""
import argparse
import json
import os
import pathlib
import secrets
import ssl
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
import uuid

ROOT = pathlib.Path(__file__).resolve().parents[1]
REGISTRY_IMAGE = "registry:2"
POSTGRES = "postgres:16-bookworm"
REGISTRY = "127.0.0.1:5000"
# What an organisation does with its HSM maker's module. The token is made again at each start, which a real one never is.
OWN_IMAGE = """FROM brigalow-offline-base
USER 0
RUN mkdir -p /etc/hsm && printf 'directories.tokendir = /tmp/tokens\\nobjectstore.backend = file\\nlog.level = ERROR\\n' > /etc/hsm/softhsm.conf
ENV SOFTHSM2_CONF=/etc/hsm/softhsm.conf
USER 10001:10001
CMD ["sh", "-ec", "mkdir -p /tmp/tokens; softhsm2-util --init-token --free --label offline --pin \\"$(cat /run/brigalow/hsm-pin)\\" --so-pin \\"$(cat /run/brigalow/hsm-pin)\\" >/dev/null; exec /usr/local/bin/brigalow-server"]
"""
CONFIG = """mode = "production"
backend = "pkcs11"
db_host = "{host}"
db_name = "brigalow"
db_user = "brigalow_runtime"
db_ca_file = "/run/brigalow/db-ca.pem"
db_password_file = "/run/brigalow/db-password"
hsm_module = "/usr/lib/softhsm/libsofthsm2.so"
hsm_token = "offline"
hsm_pin_file = "/run/brigalow/hsm-pin"
"""
OWNER = """mode = "production"
backend = "disabled"
db_host = "{host}"
db_name = "brigalow"
db_user = "postgres"
db_ca_file = "/run/brigalow/db-ca.pem"
db_password_file = "/run/brigalow/db-password"
"""

p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
p.add_argument("--context", required=True)
a = p.parse_args()
docker = ["docker", "--context", a.context]
started = time.monotonic()


def say(text):
    print(f"[{time.monotonic() - started:4.0f} s] {text}", flush=True)


def run(*command, **kwargs):
    return subprocess.run([str(c) for c in command], check=True, **kwargs)


def ask(*command, **kwargs):
    return run(*command, capture_output=True, **kwargs).stdout


def openssl(*command):
    run("openssl", *command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def private(folder, files, owner):
    """A folder that only one of the containers can read, as scripts/production.py wants it."""
    folder.mkdir(mode=0o700)
    for name, content in files.items():
        (folder / name).write_bytes(content if isinstance(content, bytes) else content.encode())
        (folder / name).chmod(0o600)
    run("sudo", "chown", "-R", f"{owner}:{owner}", folder)
    return folder


def rule(chain, *words):
    run("sudo", "iptables", "-I", chain, *words)


def cut_off():
    """Docker itself and every container can only reach private addresses. The runner's own connection stays."""
    for chain, who in (("OUTPUT", ["-m", "owner", "--uid-owner", "0"]), ("DOCKER-USER", [])):
        rule(chain, *who, "-j", "REJECT")
        for near in ("127.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"):
            rule(chain, *who, "-d", near, "-j", "RETURN" if chain == "DOCKER-USER" else "ACCEPT")
    refused = subprocess.run([*docker, "pull", "hello-world"], capture_output=True)
    assert refused.returncode, "Docker can still reach the internet, so this would prove nothing"
    inside = subprocess.run([*docker, "run", "--rm", "--pull=never", POSTGRES, "bash", "-c", "exec 3<>/dev/tcp/1.1.1.1/443"], capture_output=True)
    assert inside.returncode, "a container can still reach the internet"
    say("no internet any more, for Docker or a container")


with tempfile.TemporaryDirectory(prefix="brigalow-offline-") as temporary:
    work = pathlib.Path(temporary)
    work.chmod(0o755)
    say("building the image an organisation would make with its HSM maker's module")
    run(*docker, "build", "--quiet", "--target", "test-runtime", "-t", "brigalow-offline-base", ".", cwd=ROOT)
    run(*docker, "build", "--quiet", "-t", "example-brigalow-hsm", "-", input=OWN_IMAGE.encode())
    for image in (REGISTRY_IMAGE, POSTGRES):
        run(*docker, "pull", "--quiet", image)
    platform = ask(*docker, "version", "--format", "{{.Server.Os}}/{{.Server.Arch}}", text=True).strip()
    packed = work / "packed"
    told = ask(sys.executable, ROOT / "scripts/offline.py", "pack", "--context", a.context, "--platform", platform, "--app-image", "example-brigalow-hsm", "--not-published", "--output", packed, text=True)
    print(told)
    said_by_pack = told.split()[-1]
    say(f"packed {sum(f.stat().st_size for f in packed.iterdir()) / 2**30:.1f} GB")

    # A computer on the other side has none of these.
    about = json.loads((packed / "bundle.json").read_text())
    for image in [*(f"{i['name']}:{i['tag']}" for i in about["images"]), about["proxy"], "example-brigalow-hsm", "brigalow-offline-base"]:
        subprocess.run([*docker, "image", "rm", "--force", image], capture_output=True)
    run(*docker, "builder", "prune", "--all", "--force", stdout=subprocess.DEVNULL)
    left = ask(*docker, "image", "ls", "--format", "{{.Repository}}", text=True)
    assert "brigalow" not in left and "nginx" not in left, left
    cut_off()

    across = work / "across"
    run("cp", "-R", packed, across)
    # The guide's order: the list, then every file with it, and only then the folder's own program.
    code = ask("sha256sum", "SHA256SUMS", cwd=across, text=True).split()[0]
    assert code == said_by_pack, "the code isn't the one that pack ended with"
    run("sha256sum", "--check", "--strict", "--quiet", "SHA256SUMS", cwd=across)
    tool = [sys.executable, "-I", across / "offline.py"]
    run(*tool, "check", across)
    (across / "added.txt").write_text("x")
    assert subprocess.run([*map(str, tool), "check", str(across)], capture_output=True).returncode, "an added file wasn't noticed"
    (across / "added.txt").unlink()
    run(*docker, "run", "-d", "--pull=never", "--name", "offline-registry", "-p", f"{REGISTRY}:5000", REGISTRY_IMAGE, stdout=subprocess.DEVNULL)
    time.sleep(2)
    said = ask(*tool, "load", across, "--context", a.context, "--registry", REGISTRY, text=True)
    print(said)
    names = dict(line.removeprefix("export ").split("=", 1) for line in said.splitlines() if line.startswith("export "))
    # Your server isn't the computer that loaded them, so it gets each one from the registry by its exact name.
    for image in [*(f"{i['name']}:{i['tag']}" for i in about["images"]), *(f"{REGISTRY}/{i['name']}:{i['tag']}" for i in about["images"]), *names.values()]:
        subprocess.run([*docker, "image", "rm", "--force", image], capture_output=True)
    for name in names.values():
        assert subprocess.run([*docker, "image", "inspect", name], capture_output=True).returncode, f"{name} is still here"
        run(*docker, "pull", "--quiet", name)
    say("the images are in the registry, and a server can get them from there")
    with tarfile.open(across / "source.tar.gz") as source:
        source.extractall(work, filter="data")
    site = next(work.glob("brigalow-*/"))
    assert (site / "docs/documents/Brigalow-Administrator-Guide.pdf").is_file()

    # A certificate authority and a database server of your own.
    secret = {n: secrets.token_hex(24) for n in ("owner", "app", "pin", "sandbox")}
    openssl("req", "-x509", "-newkey", "rsa:3072", "-nodes", "-keyout", work / "ca.key", "-out", work / "ca.pem", "-days", "2", "-subj", "/CN=Example CA", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    openssl("req", "-new", "-newkey", "rsa:3072", "-nodes", "-keyout", work / "tls.key", "-out", work / "tls.csr", "-subj", "/CN=localhost")
    (work / "ext").write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,DNS:postgres,DNS:restored\n")
    openssl("x509", "-req", "-in", work / "tls.csr", "-CA", work / "ca.pem", "-CAkey", work / "ca.key", "-CAcreateserial", "-out", work / "tls.crt", "-days", "1", "-extfile", work / "ext")
    for file in ("tls.key", "tls.crt"):
        (work / file).chmod(0o644)

    def database(name):
        start = "install -o postgres -m 600 /tls.key /tls.crt /tmp/ && exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tmp/tls.crt -c ssl_key_file=/tmp/tls.key"
        run(*docker, "run", "-d", "--pull=never", "--name", name, "--network", "example-servers", "-e", f"POSTGRES_PASSWORD={secret['owner']}", "-v", f"{work}/tls.key:/tls.key:ro", "-v", f"{work}/tls.crt:/tls.crt:ro",
            "--entrypoint", "sh", POSTGRES, "-ec", start, stdout=subprocess.DEVNULL)
        for _ in range(60):
            # Over the network, because the first start only listens inside.
            if not subprocess.run([*docker, "exec", name, "pg_isready", "-q", "-h", "127.0.0.1", "-U", "postgres"], capture_output=True).returncode:
                return
            time.sleep(1)
        raise AssertionError("the database didn't start")

    def sql(name, query, base="brigalow"):
        return ask(*docker, "exec", "-i", name, "psql", "-U", "postgres", "-d", base, "-At", "-v", "ON_ERROR_STOP=1", input=query, text=True).strip()

    run(*docker, "network", "create", "--internal", "example-servers", stdout=subprocess.DEVNULL)
    database("postgres")
    sql("postgres", "CREATE DATABASE brigalow", "postgres")
    ca = (work / "ca.pem").read_bytes()

    def admin(host, *words):
        """brigalow-admin, with the owner's login. It never shares a folder with the server."""
        folder = work / f"owner-{secrets.token_hex(4)}"
        private(folder, {"config.toml": OWNER.format(host=host), "db-ca.pem": ca, "db-password": secret["owner"]}, 10001)
        return ask(*docker, "run", "--rm", "--network", "example-servers", "-v", f"{folder}:/run/brigalow:ro", "-e", "BRIGALOW_CONFIG=/run/brigalow/config.toml", names["BRIGALOW_IMAGE"], "brigalow-admin", *words, text=True)

    org, project = str(uuid.uuid4()), str(uuid.uuid4())
    admin("postgres", "migrate")
    sql("postgres", f"CREATE ROLE brigalow_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS IN ROLE brigalow_app PASSWORD '{secret['app']}'")
    admin("postgres", "org-create", "--org", org, "--name", "Example Department")
    admin("postgres", "project-create", "--org", org, "--project", project, "--name", "Scripts")
    say("the database is set up")

    people = {"public_url": "https://localhost:8443", "authorities": [{"org_id": org, "name": "example", "issuer": "https://login.internal.example", "jwks_url": "https://login.internal.example/jwks",
              "human": {"client_id": "brigalow", "authorization_url": "https://login.internal.example/authorize", "token_url": "https://login.internal.example/token", "group_roles": {"admins": "org_admin"}}}]}
    tls = private(work / "tls", {"tls.crt": (work / "tls.crt").read_bytes(), "tls.key": (work / "tls.key").read_bytes()}, 101)

    def serve(host):
        """deploy/production, started the way its guide says."""
        folder = private(work / f"config-{host}", {"config.toml": CONFIG.format(host=host), "identity.json": json.dumps(people), "db-ca.pem": ca, "db-password": secret["app"], "hsm-pin": secret["pin"]}, 10001)
        env = {**names, "BRIGALOW_CONFIG_DIR": folder, "BRIGALOW_TLS_DIR": tls}
        # It looks at who owns the files, so it has to be able to read those folders.
        compose = ["sudo", "env", *(f"{k}={v}" for k, v in env.items()), sys.executable, site / "scripts/production.py", "--context", a.context]
        run(*compose, "config", "--quiet")
        run(*compose, "create")
        server = ask(*docker, "ps", "-aq", "--filter", "label=com.docker.compose.service=server", text=True).split()
        assert len(server) == 1, server
        # Your own network would already let the server reach the database.
        run(*docker, "network", "connect", "example-servers", server[0])
        run(*compose, "up", "-d", "--pull", "never", "--wait", "--wait-timeout", "120")
        trust = ssl.create_default_context(cafile=str(work / "ca.pem"))
        client = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=trust))
        with client.open("https://localhost:8443/healthz", timeout=10) as answer:
            assert json.loads(answer.read()) == {"status": "ok", "mode": "production", "signing_available": True}
        return lambda: run(*compose, "down")

    try:
        stop = serve("postgres")
        say("the site answers over TLS, with its database and its key service")

        # The sandbox from the same folder checks a script, with no way out.
        token = secret["sandbox"]
        run(*docker, "run", "-d", "--pull=never", "--name", "offline-sandbox", "--network", "none", "--memory", "4g", "-e", f"SANDBOX_TOKEN={token}", names["BRIGALOW_SANDBOX_IMAGE"], stdout=subprocess.DEVNULL)
        script = "import base64,json,sys,time,urllib.request\nbody=json.dumps({'version':1,'nonce':'%s','name':'Hello.ps1','content':base64.b64encode(b'Write-Output 1').decode()}).encode()\nfor _ in range(60):\n  try:\n    r=urllib.request.Request('http://127.0.0.1:8088/scan',data=body,headers={'authorization':'Bearer '+sys.argv[1]}); print(urllib.request.urlopen(r,timeout=200).read().decode()); break\n  except urllib.error.URLError: time.sleep(1)" % uuid.uuid4()
        report = json.loads(ask(*docker, "exec", "offline-sandbox", "python3", "-I", "-c", script, token, text=True))
        assert report["antivirus"]["completed"], report
        say("the sandbox checked a script")

        # Back up, lose the database, restore it to a new server, and start on that. The guide has the same commands.
        before = sql("postgres", "SELECT count(*) FROM brigalow.audit_entries")
        roles = ask(*docker, "exec", "postgres", "pg_dumpall", "-U", "postgres", "--roles-only", "--no-role-passwords")
        dump = ask(*docker, "exec", "postgres", "pg_dump", "-U", "postgres", "--format=custom", "brigalow")
        stop()
        run(*docker, "rm", "--force", "--volumes", "postgres", stdout=subprocess.DEVNULL)
        database("restored")
        # The owner is there already, so its line is the only one that can fail.
        subprocess.run([*docker, "exec", "-i", "restored", "psql", "-U", "postgres", "-q"], input=roles, capture_output=True, check=True)
        sql("restored", "CREATE DATABASE brigalow", "postgres")
        run(*docker, "exec", "-i", "restored", "pg_restore", "-U", "postgres", "-d", "brigalow", "--exit-on-error", input=dump)
        sql("restored", f"ALTER ROLE brigalow_runtime PASSWORD '{secret['app']}'")
        assert sql("restored", "SELECT count(*) FROM brigalow.audit_entries") == before
        admin("restored", "database-moved", "--org", org)
        stop = serve("restored")
        after = sql("restored", "SELECT count(*) FROM brigalow.audit_entries WHERE entry->>'action' LIKE '%moved%'")
        assert after == "1", after
        say("restored to a new server, and the site runs on that")
        stop()
    except BaseException:
        for name in ("server", "proxy"):
            for container in ask(*docker, "ps", "-aq", "--filter", f"label=com.docker.compose.service={name}", text=True).split():
                shown = subprocess.run([*docker, "logs", "--tail", "40", container], capture_output=True, text=True)
                text = shown.stdout + shown.stderr
                for value in secret.values():
                    text = text.replace(value, "[hidden]")
                print(name, text[-3000:])
        raise
    finally:
        run("sudo", "chmod", "-R", "u+rwX", work)
        run("sudo", "chown", "-R", str(os.getuid()), work)
print("AT-OPS-07: packed, carried across, installed with no internet access, backed up, lost and restored")
