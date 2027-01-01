# Single-instance production reference

This directory helps you run Brigalow on your own servers. For Azure, use [the Azure deployment](../azure/README.md) instead. If your servers have no internet access, start with [Install without internet access](../../docs/guides/offline.md).

It supplies deployment configuration, not a running production service. Use the exact tested revision, an operator-reviewed image including your vendor PKCS#11 provider, external PostgreSQL with verified TLS, a configured RS256 OIDC provider and operator-supplied TLS certificates. No CA purchase, cloud account or production deployment is performed by these files or tests.

Supported topology: one server, one TLS proxy, external Postgres and a vendor HSM. In-progress OIDC login state is process-local: restarting the server requires restarting that login. Existing authenticated sessions remain in Postgres. Do not scale beyond one server; the Helm chart rejects that setting and uses Recreate updates to prevent overlapping server pods. HA and vendor-device qualification remain outside this reference.

## Build and qualify

Build the `production` target from the repository's root Dockerfile using an explicitly named Docker context. The final image runs as UID/GID 10001, includes the server and operator commands, and defaults to production mode. It contains neither a compiler nor SoftHSM. Builder/runtime base images are pinned by digest. Rebuild and scan OS packages and the vendor provider as part of your image release process.

Extend that image with your licensed/reviewed vendor PKCS#11 module and its required non-secret configuration. Configure `hsm_module` to the exact path and `hsm_token` to the intended token label. With `backend = "pkcs11"`, the stock image cannot sign without that provider; it never falls back. Do not deploy the `test-runtime` target: it adds SoftHSM solely for isolated acceptance tests.

`python3 scripts/e2e.py --context <local-context>` validates the production image contract, then starts a separate production-mode container with the test-only provider, external test Postgres/IdP and generated credentials. The real TLS proxy is checked for body/rate limits and secret-free output. No real HSM or cluster is contacted. A successful SoftHSM run is not evidence about vendor hardware, firmware, backup or key attestation.

## Migrate and bootstrap separately

Stop the single application instance during schema upgrades. Take and verify an operator-controlled backup/checkpoint first. Migration and bootstrap credentials must never be mounted in the server container or its Kubernetes Secret.

Run the released `brigalow-admin` command using a separate private config file selected by `BRIGALOW_CONFIG`. It needs only DB settings and `backend = "disabled"`; it never loads a key provider. Database credentials still come from a 0600 regular file or environment, with TLS verification enabled. The operator role must own migration objects and be a superuser or have CREATEROLE/BYPASSRLS plus schema-creation authority. Restrict this role to the offline provisioning process.

`brigalow-admin` is in the image. Put the owner's `config.toml`, the database's CA certificate and the owner's password in a folder of their own, owned by UID 10001 like the server's, and run it like this:

```toml
# owner/config.toml
mode = "production"
backend = "disabled"
db_host = "postgres.internal.example"
db_name = "brigalow"
db_user = "postgres"
db_ca_file = "/run/brigalow/db-ca.pem"
db_password_file = "/run/brigalow/db-password"
```

```bash
admin() { docker run --rm -v "$PWD/owner:/run/brigalow:ro" -e BRIGALOW_CONFIG=/run/brigalow/config.toml "$BRIGALOW_IMAGE" brigalow-admin "$@"; }
admin migrate
```

If the database is in a container too, add `--network` with its network. **Make the empty database first,** for example with `createdb brigalow`.

1. `brigalow-admin migrate` applies embedded migrations under SQLx's lock. Repeating it is safe. If it fails, it says why, and never shows the database's own error text, because that can hold data. Migrations never run in the HTTP server or on each replica.
2. Provision a separate login through your DB administration process: NOSUPERUSER, NOCREATEDB, NOCREATEROLE, NOREPLICATION, NOBYPASSRLS; grant only membership in `brigalow_app`. Set its password interactively or through your secret manager. A CA operator, if used, gets a separate login inheriting `brigalow_ca`, not `brigalow_app`.
3. `brigalow-admin org-create --org <UUID> --name <name>` creates the tenant and its first audit event atomically. Repeating the same UUID/name does nothing; a conflicting name fails rather than renaming the tenant. `brigalow-admin org-rename --org <UUID> --name <name>` corrects the name later, and the audit log keeps both. `brigalow-admin project-create --org <UUID> --project <UUID> --name <name>` does the same for a project, so you can put its ID in the script portal's settings before anyone signs in.
4. Configure that exact organisation UUID in `identity.json`. Map the operator's IdP groups to required roles. At least one group needs `org_admin`. After that, administrators can give everyone else roles on the **Users** page, except key custodians. Org administration does not grant signing/approval authority; keep requester, custodian and approver separation.
5. Start the application with the restricted runtime login. It refuses missing, extra, failed or checksum-mismatched migrations. Do not run an older binary against a newer schema; restore through the documented recovery procedure if rollback is necessary.

## Assemble a candidate configuration

The following example uses private DNS names and file paths **inside** the reference container. Replace the database host, provider module, token label, IdP endpoints and sample organisation UUID with values from provisioning. The runtime needs read access to its credential files. Its DB login and HSM token must be distinct from the migration owner and optional CA operator.

`config.toml`

```toml
mode = "production"
backend = "pkcs11"
db_host = "postgres.internal.example"
db_port = 5432
db_name = "brigalow"
db_user = "brigalow_runtime"
db_ca_file = "/run/brigalow/db-ca.pem"
db_password_file = "/run/brigalow/db-password"
hsm_module = "/opt/vendor/lib/pkcs11.so"
hsm_token = "brigalow-signing"
hsm_pin_file = "/run/brigalow/hsm-pin"

[[trust_anchors]]
name = "internal-code-signing"
tier = "private"
file = "/run/brigalow/code-signing-root.der"
```

`identity.json` for the first human administrators and custodians

```json
{
  "public_url": "https://signing.internal.example",
  "ca_file": "/run/brigalow/idp-ca.pem",
  "authorities": [{
    "org_id": "11111111-1111-4111-8111-111111111111",
    "name": "staff",
    "issuer": "https://idp.internal.example",
    "jwks_url": "https://idp.internal.example/keys",
    "human": {
      "client_id": "brigalow",
      "authorization_url": "https://idp.internal.example/authorize",
      "logout_url": "https://idp.internal.example/logout",
      "token_url": "https://idp.internal.example/token",
      "group_roles": {
        "signing-admins": "org_admin",
        "signing-custodians": "key_custodian"
      }
    }
  }]
}
```

To give a group a role in one project only, add `group_projects` beside `group_roles`. Without it, groups only give roles for the whole organisation. Versions before 1.122 don't start with it, so take it out before you go back.

```json
"group_projects": [
  { "group": "payroll-approvers", "role": "approver", "project": "22222222-2222-4222-8222-222222222222" }
]
```

The same file works with Compose and with the Helm chart, where it's in the Secret that `existingSecret` names. The server reads it when it starts. [How to keep teams apart](../../docs/documents/source/admin-guide/01-access.md#keep-teams-apart).

1. Register the public OIDC client with S256 PKCE and the exact callback `https://signing.internal.example/auth/11111111-1111-4111-8111-111111111111/staff/callback`. Use the issuer and endpoints published by your IdP. Match the origin to the actual HTTPS port if it differs from 443.
2. After owner bootstrap and startup, check `/livez` and `/healthz` through the trusted TLS proxy. Readiness should report `mode: production` and `signing_available: true`. Open `/auth/<org>/staff/login` to test the group mapping. Keep an org administrator and a key custodian in separate accounts.
3. Have an administrator create the project. Have the custodian generate a **test** key, request a CSR, import the private-CA-issued code-signing chain and activate it. The administrator can then bind the key to a test policy. Record the project, key and policy UUIDs. [Lifecycle routes and input fields](../../docs/development.md#key-custody-setup-phase-2)
4. Add a workload authority with the exact CI issuer, JWKS URL, project UUID, policy UUID and verified repository/ref/workflow/environment rules. Restart the single server to load the configuration. Exercise signing with the intended identity and independently verify the result. [GitHub OIDC setup](../../docs/integrations/github-actions.md) · [Client walkthrough](../../docs/getting-started.md#sign-your-own-artifact)

### Add the script portal

To let people upload files, add `[intake]` to `config.toml` and run a sandbox you isolate yourself. [How to set it up](../../docs/script-portal.md#set-it-up). The sandbox isn't part of this Compose file or the Helm chart. Brigalow must be able to reach it, and it must not be able to reach anything.

For timestamps, add `[tsa]` to `config.toml`, or `[[tsa]]` for up to four services, and put their certificates in the same folder. [How to choose them](../../docs/guides/timestamps.md). For the audit log, email and threat lists, see the [SIEM](../../docs/guides/siem.md), [email](../../docs/guides/email.md) and [threat list](../../docs/guides/threat-lists.md) guides. Email needs Azure.

## Docker Compose

Set `BRIGALOW_IMAGE` to the reviewed immutable image digest, `BRIGALOW_CONFIG_DIR` to a private directory owned/readable by UID 10001, and `BRIGALOW_TLS_DIR` to a private directory owned/readable by UID 101. Values select paths/images; never put PINs or passwords in the Compose file. Both directories must have mode 0700; all files must be regular files with mode 0600.

The config directory contains `config.toml`, `identity.json`, DB CA certificate, credential files, trust anchors and any referenced configuration. Use `/run/brigalow/...` paths in config. The TLS directory contains `tls.crt` and `tls.key`. TLS certificates must match the external URL configured in `identity.json`.

Use `python3 scripts/production.py --context <context> config --quiet` before an operator-authorised rollout, then the same checked entry point with `up -d`. The private folders belong to the containers' users, so it needs `sudo`, and `sudo` forgets what you exported. Name everything again:

```bash
sudo env BRIGALOW_IMAGE="$BRIGALOW_IMAGE" BRIGALOW_PROXY_IMAGE="$BRIGALOW_PROXY_IMAGE" \
  BRIGALOW_CONFIG_DIR=/srv/brigalow/config BRIGALOW_TLS_DIR=/srv/brigalow/tls \
  python3 scripts/production.py --context default up -d --wait
```

Leave out `BRIGALOW_PROXY_IMAGE` if the server gets that image from Docker Hub. The entry point rejects mutable image tags, missing files, symlinks and permissive directory/file modes and ownership mismatching each container UID. The bind-mount reference assumes ordinary Linux Docker UID mapping; user namespaces or desktop file sharing require separate ownership qualification. Direct Compose invocation bypasses these input guards and is not the supported entry point. The default host binding is loopback port 8443; selecting another bind address is an explicit operator network decision. The backend HTTP port is never published. The runtime mounts that private directory read-only; credential changes require a controlled server restart. Never place owner credentials in that directory.

The proxy uses TLS 1.2/1.3, 64 KiB body limits (101 MB for the script portal's upload addresses), bounded headers/connections/timeouts, an IP budget and no automatic upstream retry. Request/error access logs are disabled because OIDC URLs can carry codes; application audit records provide business/security history. Use infrastructure metrics and health probes that do not capture credentials. Do not put an unconfigured proxy in front that lets clients choose their own source-IP identity; the reference ignores caller-supplied forwarding headers.

## Back up and restore

**Back up three things:** the database, the two private folders, and your HSM by its maker's own method. Brigalow can't give you the keys.

The commands below are for a PostgreSQL server in a container called `postgres`. On your own server, leave out `docker exec postgres`. `brigalow.dump` holds what people uploaded, so keep it as safe as the site. `umask` keeps other people on the server from reading it.

```bash
umask 077
docker exec postgres pg_dumpall -U postgres --roles-only --no-role-passwords > roles.sql
docker exec postgres pg_dump -U postgres --format=custom brigalow > brigalow.dump
```

**To restore,** stop Brigalow first. Then, on an empty server called `restored`:

1. Put back the logins. It says that `postgres` is there already, and that's fine:

   ```bash
   docker exec -i restored psql -U postgres -q < roles.sql
   docker exec restored createdb -U postgres brigalow
   ```

2. Put back the database, and give Brigalow's login its password again, because the copy doesn't have it. `\password` asks for it, so it isn't in your command history:

   ```bash
   docker exec -i restored pg_restore -U postgres -d brigalow --exit-on-error < brigalow.dump
   docker exec -it restored psql -U postgres -d brigalow -c '\password brigalow_runtime'
   ```

3. Write the move in the audit log, with the owner's login, once for each organisation:

   ```bash
   admin database-moved --org <organisation UUID>
   ```

   `admin` is the command from *Migrate and bootstrap separately*, with the new server as `db_host` in `owner/config.toml`.

4. Change `db_host` in `config.toml`, and start Brigalow. Check that `/healthz` says `ok`, that your last signed files are there, and that the HSM has every key that's **Active**.

**What happened after the backup is lost.** Compare the audit log with your SIEM's copy, and block again anyone who was blocked since. `docs/operations.md` has the rest of the order. A test does these steps for every change, with a few rows of test data and a software HSM. Only the password is set another way there, because nobody is there to type it. We haven't done them with a real HSM or a large database.

## Helm

The chart requires an immutable image digest, an existing runtime-only Secret and explicit egress destination/port rules. A default-deny NetworkPolicy admits HTTP only from the configured TLS ingress namespace and pod labels. DNS uses kube-system/k8s-app=kube-dns; adapt this selector for the intended cluster. The CNI must actually enforce NetworkPolicy. If you use a SIEM, threat lists or a script sandbox, allow egress to them too. Supply a separately configured TLS ingress with the same body/header/connection/time limits as the Compose proxy, including the larger ones for uploads; the chart intentionally does not create public ingress or certificates.

Run migrations as an explicit owner-controlled one-shot job/command before applying the server revision. Do not add owner credentials to the chart's runtime Secret. Projected runtime secrets are copied to regular 0600 files in a memory-backed volume, with no service-account token, root user, writable root filesystem or Linux capabilities.

`/livez` reports HTTP process liveness and does not restart the service for a database outage. `/healthz` checks database reachability and the logged-in PKCS#11 session (or the key in Azure Key Vault) with a bounded response timeout; busy/unavailable HSM checks make it answer 503, so monitor it. The chart's readiness probe uses `/livez`: the server only starts listening once it has reached the database and the HSM, and after that the site stays reachable while the HSM is away, and approved uploads wait. This probe does not create a signature or prove a particular key's policy/availability. Set vendor module transport timeouts; an uninterruptible native call requires operator recovery. In-flight signing intents must never be blindly retried.

**When the HSM restarts or the network breaks, Brigalow connects again by itself,** and you don't have to restart it. The exception is a refused PIN: Brigalow tries it once, writes **the HSM didn't accept the login, so Brigalow has stopped trying** to its log, so that it doesn't lock the account. It also stops after five logins in a row that the HSM didn't accept without saying why. Stop Brigalow before anybody changes the PIN. Put the right PIN in `hsm-pin` first, and restart Brigalow after that. [Operations](../../docs/operations.md#when-the-connection-to-an-hsm-is-lost) has what the log says and what to do. We've tried this with a software HSM only, so try it with yours before go-live.

Before go-live, qualify the actual HSM/provider, TLS/IdP and restricted DB roles, validate ingress/CNI enforcement, pin the signing/audit public keys independently, rehearse your real HSM/DB restore procedure and review the exact deployed image/configuration. The repository tests establish software/reference-container behaviour only. No HA, public trust, FIPS validation or compliance certification is claimed.
