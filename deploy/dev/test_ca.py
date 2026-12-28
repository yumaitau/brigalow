"""Exercise the real operator CLI across process restarts; runtime network has no egress."""
import json
import os
import pathlib
import secrets
import subprocess
import sys
import tempfile
import uuid

binary = "/work/target/debug/brigalow-ca"
org, db_user = sys.argv[1:]
def run(*args, ok=True):
    result = subprocess.run(args, capture_output=True, timeout=60)
    if (result.returncode == 0) != ok:
        raise AssertionError("CA command failed expectation; diagnostics withheld")
    return result.stdout
with tempfile.TemporaryDirectory(prefix="brigalow-ca-") as temporary:
    root = pathlib.Path(temporary)
    os.chdir(root)
    (root / "tokens").mkdir()
    (root / "softhsm.conf").write_text(f"directories.tokendir = {root}/tokens\nobjectstore.backend = file\n")
    os.environ["SOFTHSM2_CONF"] = str(root / "softhsm.conf")
    pin, so_pin = secrets.token_hex(24), secrets.token_hex(24)
    run("softhsm2-util", "--init-token", "--free", "--label", "brigalow-ca-test", "--pin", pin, "--so-pin", so_pin)
    (root / "pin").write_text(pin)
    (root / "pin").chmod(0o600)
    (root / "runtime.toml").write_text(f'''mode = "production"
backend = "pkcs11"
backend_id = "ca-isolated-test"
hsm_module = "/usr/lib/softhsm/libsofthsm2.so"
hsm_token = "brigalow-ca-test"
hsm_pin_file = "{root}/pin"
db_host = "postgres"
db_user = "{db_user}"
db_password_file = "/test-secrets/app_password"
db_ca_file = "/test-secrets/ca.crt"
''')
    os.environ["BRIGALOW_CONFIG"] = str(root / "runtime.toml")
    run(binary, "init", "--subject", "CN=Ephemeral operator issuer", "--output", "issuer")
    run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
        "-keyout", "root.key", "-out", "root.pem", "-days", "30", "-subj", "/CN=Ephemeral offline root",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    pathlib.Path("issuer.ext").write_text("basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nextendedKeyUsage=codeSigning\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n")
    run("openssl", "x509", "-req", "-in", "issuer/issuer.csr", "-CA", "root.pem", "-CAkey", "root.key",
        "-set_serial", "1", "-days", "20", "-extfile", "issuer.ext", "-out", "issuer.pem")
    for name in ["root", "issuer"]:
        run("openssl", "x509", "-in", name + ".pem", "-outform", "DER", "-out", name + ".der")
    profile = str(uuid.uuid4())
    pathlib.Path("ca.json").write_text(json.dumps({"org": org, "issuer_key_file": "issuer/issuer-key.json",
        "chain": ["issuer.der"], "anchors": ["root.der"], "profiles": [{"id": profile,
        "oid": "1.3.6.1.4.1.32473.1", "subject": "CN=Ephemeral daily profile"}]}))
    # The leaf key is generated for this test only. Production leaves originate from
    # the signing backend via its CSR API; this CLI never imports or exports keys.
    run("openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
        "-keyout", "leaf.key", "-out", "leaf.csr", "-subj", "/CN=Untrusted CSR name")
    args = [binary, "--ca", "ca.json"]
    run(*args, "issue", "--profile", profile, "--csr", "leaf.csr", "--output", "issued")
    # New process: same day cannot issue again, even for the same key. Each refusal says why, and leaves no empty folder.
    def refused(words, *command):
        result = subprocess.run(command, capture_output=True, text=True, timeout=60)
        assert result.returncode == 1 and words in result.stderr, f"expected: {words}"
        assert pin not in result.stderr
    day = str(int(__import__("time").time()) // 86400)
    issue = ["issue", "--profile", profile, "--csr", "leaf.csr", "--output"]
    refused(f"export with --day {day}", *args, *issue, "duplicate")
    refused("Choose one that", *args, *issue, "issued")
    refused("in the --ca file", *args, "issue", "--profile", str(uuid.uuid4()), "--csr", "leaf.csr", "--output", "stranger")
    refused("signed by that key", *args, "issue", "--profile", profile, "--csr", "root.pem", "--output", "not-a-csr")
    refused("Nothing was issued", *args, "export", "--profile", profile, "--day", "1", "--output", "long-ago")
    refused("Write it like", binary, "init", "--subject", "not a name", "--output", "no-name")
    refused("Nothing was issued", *args, "revoke", "--profile", profile, "--day", "1")
    refused("Add --ca", binary, *issue, "no-ca")
    changed = json.loads(pathlib.Path("ca.json").read_text())
    changed["profiles"][0]["subject"] = "CN=Another"
    pathlib.Path("changed.json").write_text(json.dumps(changed))
    refused("when it was first used", binary, "--ca", "changed.json", *issue, "changed")
    # An issuer that ends too soon is found before a new profile's certificate for the day is used up.
    run("openssl", "x509", "-req", "-in", "issuer/issuer.csr", "-CA", "root.pem", "-CAkey", "root.key",
        "-set_serial", "2", "-days", "2", "-extfile", "issuer.ext", "-outform", "DER", "-out", "short.der")
    fresh, broken = str(uuid.uuid4()), str(uuid.uuid4())
    changed = json.loads(pathlib.Path("ca.json").read_text())
    changed["profiles"].append({**changed["profiles"][0], "id": fresh})
    pathlib.Path("both.json").write_text(json.dumps(changed))
    pathlib.Path("short.json").write_text(json.dumps({**changed, "chain": ["short.der"]}))
    fresh_issue = ["issue", "--profile", fresh, "--csr", "leaf.csr", "--output"]
    refused("been used up", binary, "--ca", "short.json", *fresh_issue, "short")
    # One that starts but can't finish keeps the day, and the next try doesn't call it issued.
    lost = {**changed, "anchors": ["issued/leaf.der"], "profiles": [{**changed["profiles"][0], "id": broken}]}
    pathlib.Path("lost.json").write_text(json.dumps(lost))
    broken_issue = ["issue", "--profile", broken, "--csr", "leaf.csr", "--output", "broken"]
    refused("lead back to the root", binary, "--ca", "lost.json", *broken_issue)
    refused("started but isn", binary, "--ca", "lost.json", *broken_issue)
    refused("never finished", binary, "--ca", "lost.json", "export", "--profile", broken, "--day", day, "--output", "broken")
    # An empty folder that was already there isn't this tool's to remove.
    pathlib.Path("mine").mkdir()
    refused("Choose one that", binary, "--ca", "both.json", *fresh_issue, "mine")
    assert pathlib.Path("mine").is_dir()
    for name in ["duplicate", "stranger", "not-a-csr", "long-ago", "no-name", "no-ca", "changed", "short", "broken"]:
        assert not pathlib.Path(name).exists(), name
    run(binary, "--ca", "both.json", *fresh_issue, "after-short")
    run(*args, "export", "--profile", profile, "--day", day, "--output", "recovered")
    assert pathlib.Path("issued/leaf.der").read_bytes() == pathlib.Path("recovered/leaf.der").read_bytes()
    run("openssl", "x509", "-inform", "DER", "-in", "issued/leaf.der", "-out", "leaf.pem")
    run("openssl", "verify", "-purpose", "any", "-CAfile", "root.pem", "-untrusted", "issuer.pem", "leaf.pem")
    run(*args, "crl", "--output", "before.crl")
    run(*args, "revoke", "--profile", profile, "--day", day)
    refused("already revoked", *args, "revoke", "--profile", profile, "--day", day)
    run(*args, "crl", "--output", "after.crl")
    for name in ["before", "after"]:
        run("openssl", "crl", "-inform", "DER", "-in", name + ".crl", "-out", name + ".pem")
        run("openssl", "crl", "-in", name + ".pem", "-verify", "-CAfile", "issuer.pem", "-noout")
        run("openssl", "verify", "-purpose", "any", "-CAfile", "root.pem", "-untrusted", "issuer.pem",
            "-CRLfile", name + ".pem", "-crl_check", "leaf.pem", ok=(name == "before"))
    # A separate HSM audit key and ordinary append-only application DB role.
    runtime = (root / "runtime.toml").read_text().replace(db_user, "brigalow_runtime")
    (root / "runtime.toml").write_text(runtime)
    audit = "/work/target/debug/brigalow-audit"
    run(audit, "init", "--output", "audit-key")
    run(audit, "checkpoint", "--org", org, "--key", "audit-key/audit-key.json", "--output", "checkpoint")
    # Each problem says what it is, and leaves no empty folder behind.
    making = [audit, "checkpoint", "--org", org, "--key", "audit-key/audit-key.json", "--output"]
    refused("already a checkpoint at entry", *making, "again")
    refused("Choose one that", *making, "checkpoint")
    refused("nothing in its audit log", audit, "checkpoint", "--org", str(uuid.uuid4()), *making[4:], "unknown")
    refused("an audit key", audit, "checkpoint", "--org", org, "--key", "root.pem", "--output", "wrong-key")
    refused("only for Azure Key Vault", audit, "init", "--output", "vault", "--org", org)
    limited = pathlib.Path("runtime.toml").read_text()
    pathlib.Path("runtime.toml").write_text(limited.replace("brigalow_runtime", db_user))
    refused("wrong database login", *making, "login")
    pathlib.Path("runtime.toml").write_text(limited)
    for name in ["unknown", "wrong-key", "vault", "login"]:
        assert not pathlib.Path(name).exists(), name
    verify = ["/work/target/debug/brig", "audit", "verify", "checkpoint/audit.jsonl", "--checkpoint",
              "checkpoint/checkpoint.json", "--public-key", "audit-key/audit-public.der"]
    run(*verify)
    pathlib.Path("checkpoint.digest").write_bytes(__import__("hashlib").sha256(pathlib.Path("checkpoint/checkpoint.bytes").read_bytes()).digest())
    independent = ["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", "audit-key/audit-public.der",
                   "-sigfile", "checkpoint/checkpoint.sig", "-in", "checkpoint.digest", "-pkeyopt", "digest:sha256"]
    run(*independent)
    pathlib.Path("checkpoint.digest").write_bytes(__import__("hashlib").sha256(b"tampered checkpoint").digest())
    run(*independent, ok=False)
    lines = pathlib.Path("checkpoint/audit.jsonl").read_bytes().splitlines(keepends=True)
    pathlib.Path("checkpoint/audit.jsonl").write_bytes(b"".join(lines[:-1]))
    run(*verify, ok=False)

print("CA operator CLI: HSM issuer survives restart, duplicate day refused, persisted outputs recovered, CRL revocation verified")
