# Get your first verified signature

Brigalow keeps the artifact on the build machine. The client sends a SHA-256 digest to a policy-bound signing key. This guide starts with a disposable lab and finishes with a request you can use against a provisioned test project.

It's for build systems. To upload scripts, Office files or programs in a browser, see [the script portal](script-portal.md).

## Run the signing lab

Use a local macOS or Linux development machine with Git, current stable Rust, a native compiler toolchain, OpenSSL 3 on PATH, Python 3 and Docker with Compose. The first build downloads crates and container images. The harness generates its own private CA, service credentials and P-256 lab key.

1. Open the repository root. For a new checkout, [install the Entire command](https://docs.entire.com/installation), sign in with `entire login`, then run the following commands.

   ```sh
   entire repo clone et/jusso-dev/brigalow
   cd brigalow
   ```

2. Choose a **local** Docker context. The commands below use Colima as an example. Replace `colima` with the name of your local engine. It must support bind mounts from your temporary directory. For the full suite, the repository directory must also be shared with the engine.

   ```sh
   rustc --version
   openssl version
   python3 --version
   docker context ls
   local_context=colima
   docker --context "$local_context" info --format '{{.Name}}'
   docker --context "$local_context" compose version
   ```

3. Run the lab. A private temporary directory under your home directory works with common desktop-engine file sharing settings.

   ```sh
   lab_tmp=$(mktemp -d "$HOME/brigalow-lab.XXXXXXXX")
   TMPDIR="$lab_tmp" scripts/e2e.sh --context "$local_context" --signing-demo
   ```

   Look for **Verified raw signature, detached CMS and timestamp against the generated lab CA.** The harness starts Postgres, a test identity provider and timestamp service on random loopback ports. It migrates the database, exercises the restricted login, provisions a test policy, invokes `brig sign` over HTTPS and verifies its outputs independently with OpenSSL. It also checks that a required timestamp failure releases no signature. On exit it removes its containers, test records, generated keys and signatures. Remove the empty parent with `rmdir "$lab_tmp"`.

For HSM custody, approvals, gates, native tools, production-mode ingress and restore coverage, run the same command without `--signing-demo`, with a new temporary directory. The full suite builds additional Linux images. To try the offline verifier tests without Docker, run `cargo test --locked -p brig --test audit --test checkpoints` in the repository.

## Sign your own artifact

Use a separately provisioned test project for this step. The disposable demo removes its project when it finishes. Ask the project administrator for the HTTPS origin, organisation and project UUIDs, exact test policy name or UUID, and public CA certificates. The HTTPS CA authenticates the service. The signing CA authenticates the certificate that signed the artifact.

1. From the checkout, build the CLI and check its version.

   ```sh
   cargo run --locked -p brig -- --version
   ```

2. Set the non-secret values below for your test project. Supply `BRIGALOW_TOKEN` through your build runner's secret injection or workload identity. Use a fresh output filename. A CMS policy needs an active RSA-3072 or P-256 key with its certificate chain.

   ```sh
   signing_origin=https://signing.example
   org_id=YOUR_ORGANISATION_UUID
   project_id=YOUR_PROJECT_UUID
   policy_name=test
   cargo run --locked -p brig -- sign \
     --server "$signing_origin" --org "$org_id" --project "$project_id" \
     --policy "$policy_name" --format cms --ca-file service-ca.pem \
     --output artifact.cms artifact.bin
   ```

3. Keep the printed request ID. If the command stops waiting before someone approves it, run it again later with `--request <ID>` to collect the signature. On success, verify the original bytes against your independently obtained signing CA. OpenSSL's `-purpose any` avoids the default S/MIME email purpose for a code-signing certificate. Use your consuming system's signing-purpose and signer-identity rules before accepting a release.

   ```sh
   openssl cms -verify -binary -inform DER -in artifact.cms \
     -content artifact.bin -CAfile signing-ca.pem -no-CApath -no-CAstore -purpose any -out /dev/null
   ```

   Without `-no-CApath -no-CAstore`, OpenSSL also accepts a signer from any authority that your computer trusts. They need OpenSSL 3.0 or later, so not the `openssl` that comes with a Mac.

   Expect `CMS Verification successful`. A required timestamp also produces `artifact.cms.tsr`. A provenance policy produces `artifact.cms.dsse.json`. Verify provenance with the separately pinned attestation key. [Provenance format](attestation-v1.md)

## When something fails

| Symptom | Next check |
| --- | --- |
| Compose cannot read a secret or mount a file | Check the context endpoint and desktop file-sharing settings. Use a writable private temporary directory shared with the local engine. |
| TLS or OIDC verification fails | Check the trusted CA, hostname, system clock, configured issuer and exact organisation audience. For a login, check the registered callback URI and IdP group mapping. |
| CLI prints a request ID, then times out | It waits five minutes, and an approval can take longer. Don't send it again. Open the request under **Approvals** to see what it's waiting for. Once it's signed, run the same command with `--request <ID>` to collect the signature. |
| CLI reports a policy/output mismatch | Preserve the ID, check the immutable policy, investigate the server response and audit trail. An upstream signature may already exist. |
| Server returns 503 at readiness | Check the restricted DB login, migration checksums and provider session. Use the separate owner command for migrations. See [operations](operations.md). |

To provision a persistent test environment, follow the [database, identity, key and policy setup](development.md). For an HSM-backed candidate, use the [single-instance operator procedure](../deploy/production/README.md).
