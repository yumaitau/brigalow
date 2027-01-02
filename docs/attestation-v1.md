# Brigalow provenance v1

Build type: `https://github.com/yumaitau/brigalow/blob/main/docs/attestation-v1.md`.

This records the identity and source claims verified by Brigalow when a build pipeline submitted a digest or uploaded a file. It doesn't assert that Brigalow observed the build, fetched the source, or met any SLSA level. An independently operated rebuild gate can provide extra evidence. No build sandbox or provenance certification is implied.

## Setup and keys

A key custodian generates and activates an online key with purpose `attestation` in the signing key's project and backend. The project administrator sets `attestation: true` and `attestation_key` to that UUID when creating the policy. Each attestation key binds to one immutable policy. Policies reject keys of the wrong purpose.

## Verified build claims

Brigalow reads source and workflow claims only from the build system's verified OIDC token, never from user-supplied metadata or upload fields.

| Field in the record | GitHub Actions | GitLab CI | Azure DevOps |
| --- | --- | --- | --- |
| `runDetails.builder.id` | `iss` | `iss` | `iss` |
| `externalParameters.repository` | `repository` | `project_path` | `rpo_uri` (without any user prefix) |
| `externalParameters.commit` | `sha` | `sha` | `rpo_ver` |
| `externalParameters.workflow` | `workflow` (or `job_workflow_ref`) | `ci_config_ref_uri` | Pipeline name from `sub` |
| `externalParameters.ref` (optional) | `ref` | `ref` | `rpo_ref` |

All five required claims (`iss`, `sub`, repository, commit, and workflow) must be non-empty.

- **Digest policies (`test` and `release`):** every submission must carry verified build claims. API tokens and human identities can't submit to an attestation-enabled digest policy.
- **Upload policies (`intake`):** a verified build pipeline must carry all five required claims, or the request fails closed (`attestation_claims_required`). People signed in to the browser and API tokens are refused the same way, unless the policy has `people_and_tokens: true`. Then Brigalow signs their files without producing a build record (`attestation` is absent).

## Statement format

The in-toto Statement v1 `subject` depends on the policy purpose:

- **Digest policies:** `subject[0].digest.sha256` is the submitted SHA-256 digest, and `subject[0].name` is the submitter-provided artifact label. `buildDefinition.internalParameters` is `{}`.
- **Upload policies:** `subject[0].digest.sha256` is the lowercase hex SHA-256 of the exact signed file that Brigalow serves for download (including any attached RFC 3161 timestamp), and `subject[0].name` is the uploaded file name. `buildDefinition.internalParameters` contains `{"unsignedSha256": "<sha256>"}`, computed from the stored unsigned upload bytes. Because the build record always hashes the signed file with SHA-256, upload policies using SHA-384 or SHA-512 for Authenticode signing can still produce build records.

The SLSA provenance v1 predicate includes:

- `buildDefinition.buildType`: this document's identifier.
- `externalParameters`: verified repository, commit, workflow and optional ref.
- `internalParameters`: `{}` for digest requests, or `{"unsignedSha256": "..."}` for uploaded files.
- `resolvedDependencies`: repository name and verified `gitCommit` digest.
- `runDetails.builder.id`: verified issuer.
- `metadata.invocationId`: Brigalow request UUID.
- `byproducts`: a Base64 JSON descriptor of verified issuer, subject and workflow.

## DSSE envelope and signing

The DSSE payload type is `application/vnd.in-toto+json`. Signatures cover the standard pre-authentication encoding `DSSEv1 <type-byte-length> <type> <payload-byte-length> <payload>`, with single ASCII spaces between components and decimal lengths. Payload and signature use standard Base64; `keyid` is the dedicated attestation key UUID. RSA uses PKCS#1 v1.5/SHA-256, P-256 uses ECDSA/SHA-256 (DER), and Ed25519 signs the whole PAE message. These use the existing RustCrypto/HSM backend, with no private-key export.

Before anything is signed, Brigalow asks the key backend for the attestation key's public key and compares it with the one it knows. With an HSM it also asks whether the private key is there and may sign, because the public one can be read either way. If the key is off or doesn't answer there, no artifact signature is made: an upload waits for up to a day (`build_record_key_unavailable`), and a digest request fails. For an upload, the sender in the saved request also has to be the one in the upload's own entry, or the request fails with `record_changed`.

The server commits the envelope in `attestation` only after all required checks, artifact signing, timestamping and envelope signing succeed. A failure returns neither signature nor envelope. `brig sign` writes `<output>.dsse.json` alongside its signature, without overwriting existing files. One authorised signing request may produce the artifact signature and its provenance signature; a release-window cap counts authorised requests, not low-level HSM operations.

## Downloading build records for uploaded files

Once an uploaded file from a verified build is signed, anyone who can download the signed file can also download its DSSE envelope as `<filename>.dsse.json`:

- Browser: `GET /orgs/{org}/scripts/{id}/attestation` (also linked as **Download build record** on the file's page).
- API: `GET /v1/orgs/{org}/scripts/{id}/attestation`.
- Status API (`GET /v1/orgs/{org}/scripts/{id}`): `has_attestation` is `true` only while the file is signed, downloadable and has a build record.

If the file isn't signed, has been stopped, is on a threat list, or its signing key or attestation key has been disabled, the attestation route returns HTTP 409 (and `GET /v1/orgs/{org}/requests/{id}` omits `attestation`). If retention has deleted the file, the attestation route returns HTTP 410 Gone (matching the signed-file download) and `has_attestation` is `false`. `GET /v1/orgs/{org}/requests/{id}` omits `attestation` then too. If the file was signed for a person or API token without a build record, it returns HTTP 404.

Version 1.122 could make a record for an upload whose subject is the Authenticode hash that was signed, without `unsignedSha256`. That isn't the SHA-256 of any file, so these routes don't offer it: `has_attestation` is `false` and the attestation route returns 404. `GET /v1/orgs/{org}/requests/{id}` still includes it.

## Verifying a build record

Consumers must pin the expected attestation public key independently, verify the DSSE signature and payload type, compare the subject digest to their local signed file, and check issuer, repository, commit and workflow claims against their own policy. `keyid` alone isn't a trust anchor.

First get the public key of the key that signs the records, and keep it somewhere safe. Somebody who can open **Keys** does this once:

1. Sign in to Brigalow, open **Keys** and choose the key for build records. Its ID is the last part of the page's address.
2. In the same browser, open `https://<your Brigalow>/v1/orgs/<organisation ID>/keys/<key ID>`, and save the page as `key.json`.
3. Take the public key out of it, and work out its fingerprint:

   ```sh
   python3 -c "import json, pathlib; pathlib.Path('attestation.der').write_bytes(bytes(json.loads(pathlib.Path('key.json').read_text())['public_key']))"
   openssl dgst -sha256 attestation.der
   ```

4. Compare that with **Public key's SHA-256** on the key's page. It's the same number, without the colons.

Then save this as `check-record.sh`. It needs Bash, Python 3 and OpenSSL:

```bash
#!/bin/bash
# check-record.sh <signed file> <build record> <public key> <build system> <repository> <commit>
# Says "Good" and ends with 0 only if everything fits. Anything else is "Not good", and ends with an error.
set -euo pipefail
[ $# = 6 ] || { echo "Not good: say the signed file, its record, the public key, the build system, the repository and the commit" >&2; exit 2; }
# Everything is copied to a new, empty folder first. So nothing from an earlier check counts, and nothing changes meanwhile.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cat < "$1" > "$work/file"
cat < "$2" > "$work/record"
cat < "$3" > "$work/key"

# What was signed, as the DSSE standard puts it together.
python3 -I - "$work" <<'PYTHON'
import base64, json, pathlib, sys
work = pathlib.Path(sys.argv[1])
try:
    record = json.loads((work / "record").read_text())
    kind = record["payloadType"].encode()
    payload = base64.b64decode(record["payload"], validate=True)
    signature = base64.b64decode(record["signatures"][0]["sig"], validate=True)
except (ValueError, KeyError, IndexError, TypeError, AttributeError):
    sys.exit("Not good: this isn't a build record, or it's damaged")
if kind != b"application/vnd.in-toto+json":
    sys.exit("Not good: this is a record of something else")
(work / "signed").write_bytes(b"DSSEv1 %d %s %d %s" % (len(kind), kind, len(payload), payload))
(work / "signature").write_bytes(signature)
(work / "payload").write_bytes(payload)
PYTHON

openssl dgst -sha256 -verify "$work/key" -keyform DER -signature "$work/signature" "$work/signed" > /dev/null 2>&1 ||
  { echo "Not good: this key didn't sign this record, or the record was changed" >&2; exit 1; }

# Only now is it worth reading what the record says.
python3 -I - "$work" "$4" "$5" "$6" <<'PYTHON'
import hashlib, json, pathlib, sys
work = pathlib.Path(sys.argv[1])
try:
    says = json.loads((work / "payload").read_text())
    (subject,) = says["subject"]
    build = says["predicate"]["buildDefinition"]["externalParameters"]
    system = says["predicate"]["runDetails"]["builder"]["id"]
    facts = [
        ("file", subject["digest"]["sha256"], hashlib.sha256((work / "file").read_bytes()).hexdigest()),
        ("build system", system, sys.argv[2]),
        ("repository", build["repository"], sys.argv[3]),
        ("commit", build["commit"], sys.argv[4]),
    ]
except (ValueError, KeyError, TypeError):
    sys.exit("Not good: the record doesn't say which file it's for, or which build sent it")
wrong = [f"the {what} is another one. The record says {said}" for what, said, wanted in facts if said != wanted]
if wrong:
    sys.exit("Not good: " + "\n          ".join(wrong))
print("Good: this is the file that was signed for this build")
print("  Name:", subject["name"])
print("  Build system:", system)
for what, said in sorted(build.items()):
    print(f"  {what.capitalize()}:", said)
PYTHON
```

Run it for each file, with the build that you expect:

```sh
bash check-record.sh Get-Report.ps1 Get-Report.ps1.dsse.json attestation.der \
  https://token.actions.githubusercontent.com example/tools 0123456789abcdef0123456789abcdef01234567
```

- **Go by how it ends, not by what OpenSSL alone says.** It ends with 0 only if the key signed the record, the record is for exactly this file, and the build system, repository and commit are the ones you gave. In a script, stop if it ends with anything else.
- **Build system** is the address that signs the build's identity: `https://token.actions.githubusercontent.com` for GitHub, your GitLab's address, or `https://vstoken.dev.azure.com/` and your organisation's ID for Azure DevOps.
- It prints the branch and the workflow as well. Compare those too, if only some of them may send files.

For Ed25519 attestation keys, put `openssl pkeyutl -verify -pubin -inkey "$work/key" -keyform DER -rawin -in "$work/signed" -sigfile "$work/signature"` in place of the `openssl dgst` command, and leave the rest as it is. A test runs exactly this script, with files and records that fit and that don't. The acceptance suites (`AT-ATT-01` and `AT-ATT-02`) reconstruct PAE with independent Python code and verify signatures with OpenSSL, including tamper rejection.
