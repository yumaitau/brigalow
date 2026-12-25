# Operations and hardening

Brigalow is self-hosted. This page is for the people who run it: limits, checkpoints, recovery, upgrades and incidents. It isn't a security or compliance certification. Before you use Brigalow for real work, run the complete acceptance suite and arrange an independent review of your exact configuration and version.

If you run it on Azure, use the [Azure guide](guides/azure-setup.md) and the [Standard Operating Procedures](documents/README.md) for the day-to-day work. For connections to other systems, see [SIEM](guides/siem.md), [email](guides/email.md) and [threat lists](guides/threat-lists.md).

## Request budgets and ingress

The server accepts at most 64 KiB request bodies, except for files sent to the script portal: up to 100 MB for each upload in the browser, and 50 MB for each file through the API. Your proxy has to allow those, as [the reference one](../deploy/production/nginx.conf) does. Configure a trusted TLS reverse proxy with connection/header/time limits and network controls; unauthenticated login/token verification and health traffic need ingress limits independently of authenticated budgets.

Operator TOML may include:

```toml
[rate_limit]
requests = 600
period_seconds = 60
```

Both values must be positive; maxima are 100,000 requests and 3,600 seconds. A fixed window starts at the credential's first use and resets on the database clock. API credentials and browser sessions have individual budgets. Workload tokens share a budget for their verified actor and authorised scope, so refreshing a JWT cannot reset it. Cross-tenant calls do not share another tenant's budget. Every authenticated API/UI request consumes a slot, including subsequently denied policy actions. Exhausted budgets return 429 and audit once per window; subsequent rejects do not flood the audit chain. Authenticated request throttling records `credential.rate_limited` with subject `request-budget` and returns 429. Database errors fail closed. Old counters are removed in bounded batches after an hour beyond reset. Keep configuration consistent through controlled restarts.

A pipeline that's refused is recorded as `pipeline.refused`, once an hour for each pipeline and reason, and 50 an hour for the organisation. After that, `pipeline.refusals_suppressed` is recorded once. The pipeline still gets a 401 each time. These limits aren't settings, and they're the same whether it sent a file or only a fingerprint.

Until 24 December 2026, a refused fingerprint was recorded as `request.rejected` with a reason starting `claim:`, up to `[rate_limit]` times for each pipeline, then `audit.claim_denials_suppressed`. If a SIEM search looks for those, change it to `pipeline.refused`. Older entries keep their old names.

Postgres updates one budget row per credential. The first rejection in each window also takes the tenant audit lock to record exhaustion. Benchmark your expected tenant load and HSM latency. Database-shared budgets do not imply support for horizontal replicas. No caller-controlled forwarding/IP header grants a different authenticated identity.

## Signed audit checkpoints

Signed audit checkpoints work with `backend = "pkcs11"`, `backend = "azure_key_vault"`, and `backend = "aws_kms"`. Software and mock backends are refused.

Use a dedicated HSM audit key and operator configuration, separate from policy and CA issuer keys. The operator command uses the restricted normal application DB role and appends checkpoint records; it never updates/deletes audit entries. Both `brigalow-audit` and PostgreSQL refuse any key UUID that is already registered in `brigalow.signing_keys`.

```sh
# PKCS#11 HSM (generates a dedicated P-256 audit key on the token):
brigalow-audit init --output audit-key

# Azure Key Vault HSM or AWS KMS (binds a pre-provisioned dedicated audit key UUID):
brigalow-audit init --output audit-key --remote-key <KEY_UUID> --org <ORG_UUID> --project <PROJECT_UUID>

brigalow-audit checkpoint --org <ORG_UUID> --key audit-key/audit-key.json --output checkpoint-001
brig audit verify checkpoint-001/audit.jsonl \
  --checkpoint checkpoint-001/checkpoint.json --public-key audit-key/audit-public.der
```

Init emits only a public key and public HSM reference. Checkpoint creation reads a DB-clock head, verifies and exports the complete prefix, signs a domain-separated canonical record, persists it, then writes public signature outputs. New events may arrive afterward; this checkpoint authenticates precisely its recorded prefix. Its payload binds version, organisation, sequence, entry hash, timestamp, key ID and algorithm. The offline verifier requires the exact prefix and independently supplied public key, rejecting suffix truncation, mixed tenants, wrong key and modified checkpoint. `brig audit verify` without checkpoint remains explicitly chain-integrity-only.

Retain the latest checkpoint outside the database and pin the audit public key through an independent trusted channel. A public key delivered alongside an untrusted replacement export does not establish authenticity. Offline verification cannot know a newer checkpoint was withheld unless the verifier already knows its expected sequence/head. Preserve keys/checkpoints through rotation and disaster recovery. Recover persisted checkpoints after output interruption rather than blindly re-signing the same head. OpenSSL can verify `checkpoint.sig` over the SHA-256 digest of `checkpoint.bytes` using `pkeyutl -verify -pubin -keyform DER -pkeyopt digest:sha256` for the initial P-256 audit key.

## Backup and recovery

Back up Postgres with an operator-controlled, encrypted and access-restricted backup system. Include all schemas/migration history, organisations, policy/approval/window records, credential hashes, audit entries/checkpoints, uploaded files and what was read in them, people's access, and the optional CA issuance/revocation/CRL ledger. Back up non-secret configuration and public certificate/key-reference files separately. Protect DB passwords, HSM PINs, OIDC/session configuration and webhook secrets using your secret manager; never place them in repository fixtures or logs.

The HSM's keys remain in the HSM. Use only its supported operator backup/HA procedures; Brigalow provides no private-key export. Preserve stable token/backend IDs and key UUIDs. A DB-only backup cannot recover missing HSM keys. Lab software keys are intentionally ephemeral and are not a production recovery mechanism.

Recovery sequence:

1. Stop signing and CA issuance. Retain current externally stored audit checkpoints and CRLs. Restore into an isolated database using the owner role; restore restricted runtime roles/grants and verify TLS configuration.
2. Verify every audit chain and the latest independently retained signed checkpoint. Compare snapshot age, CA revocations, CRL numbers and consumed release-window caps against external evidence. An older DB snapshot can lose revocations or consumed authority; reconcile before enabling service.
3. Confirm every required HSM key reference resolves to the expected public key and remains sensitive/non-exportable. Do not silently generate replacements or select software keys.
4. Confirm pending approvals remain pending. Investigate interrupted `gating`, `signing`, CA issuance and CRL intents using backend/audit evidence. Never automatically repeat a possibly completed signature.
5. Reconcile credentials, policies, windows and configuration, then re-enable only the intended services. Test operator-owned recovery procedures periodically.

`scripts/backup_restore.py` is a harness-only destructive drill. `scripts/e2e.sh --context <local-context>` invokes it against uniquely named disposable Compose resources. It dumps the generated test DB, restores a scratch copy, wipes only that scratch DB, restores again, verifies all audit chains/checkpoints and exact request states, and proves the restored HSM reference can sign a digest independently verified by OpenSSL. The source DB is never dropped. This does not test a vendor HSM backup or a production restore.

## Single-instance deployment and readiness

Use the [production reference](../deploy/production/README.md) for the container image, TLS Compose configuration, Helm chart, separate migration command and organisation bootstrap. Production startup requires a PKCS#11, Azure Key Vault, or AWS KMS HSM backend, configured identity and the exact applied migration set/checksums. The runtime cannot apply migrations or rewrite their history. `brigalow-admin` is a separate owner-only process; its credentials must never reach the server.

Only one server replica is supported. Pending OIDC state is process-local, so restart invalidates unfinished logins; authenticated sessions and signing intents remain in Postgres. Helm rejects additional replicas. A shared database alone does not provide login coordination or qualify vendor HSM failover. There is no exactly-once hardware-signature guarantee across crashes.

`/livez` checks process liveness; `/healthz` also checks Postgres and, in production, the logged-in HSM session or the key in Azure Key Vault. It asks Key Vault at most once a minute. An unavailable/busy HSM makes readiness fail without signing. Vendor transport timeouts remain operator-owned because native calls cannot be forcibly cancelled safely.

The chart requires a digest-pinned provider image, runtime-only Secret and explicit egress rules. It supplies a default-deny NetworkPolicy, private ClusterIP service and restricted container. Projected secrets are copied into memory-backed regular 0600 files; changes require rollout. A real cluster must enforce the policy through its CNI and supply trusted TLS ingress. Local rendering and disposable Compose tests do not establish cluster or vendor-device readiness. We've run Brigalow on Azure, but not on a real cluster or with a vendor's PKCS#11 HSM.

## Prometheus metrics and alerting

Brigalow exposes Prometheus text-format metrics (`text/plain; version=0.0.4; charset=utf-8`) on two strictly separated surfaces:

1. **Per-organisation authenticated metrics (`GET /v1/orgs/{org}/metrics`):** Requires an `Auditor` or `OrgAdmin` session/bearer token and is strictly tenant-isolated via Postgres RLS. Reports key counts by state, expiring (`brigalow_keys_expiring_30d`) and expired (`brigalow_keys_expired`) active leaf certificates, policy counts by purpose, open release windows, signing request counts by state, signed SBOM count (`brigalow_signed_sboms_total`), audit log entry count, failing SIEM feeds (`brigalow_siem_feeds_failing`), and pending alert emails (`brigalow_mail_outbox_pending`). No secrets, artifact names, or user PII are included.
2. **Optional internal process listener (`metrics_bind = "127.0.0.1:9090"` or `BRIGALOW_METRICS_BIND`):** Disabled by default. When bound on loopback or an internal scrape network, serves `GET /metrics` with process-level SRE gauges only (`brigalow_up`, `brigalow_mode_production`, `brigalow_database_healthy`, `brigalow_signing_backend_healthy`, `brigalow_tsa_configured`, `brigalow_signing_workers_capacity`, `brigalow_signing_workers_available`) and zero tenant data.

Recommended alerts:
- `brigalow_signing_backend_healthy == 0` or `brigalow_database_healthy == 0`
- `brigalow_keys_expired > 0` (critical) or `brigalow_keys_expiring_30d > 0` (warning)
- `brigalow_siem_feeds_failing > 0` or `brigalow_mail_outbox_pending > 0` for > 15m

## Parser fuzzing

Application code builds on stable Rust. Fuzz instrumentation alone uses nightly and pinned `cargo-fuzz 0.13.2`. Run `python3 scripts/fuzz.py` after installing those tools. The five targets cover request/policy JSON, X.509/CMS/CSR wrappers, audit/checkpoint parsing, Office files, and programs and installers. The last two damage good sample files, because Brigalow's server reads those itself. Public certificate seeds are generated at run time; private generation material is temporary and discarded. Inputs are capped at 64 KiB with time/memory limits. CI gives each target 15 seconds; extend locally with `BRIGALOW_FUZZ_SECONDS` (maximum 300). Bounded fuzzing is regression evidence, not proof of parser safety. Reproduce/minimise crashes before committing a regression fixture, and ensure it contains no secrets.

## Lab-signed release artifacts

The manual `lab-signed release bundle` workflow builds Linux binaries/provider with stable Rust and locked dependencies, packages them with LICENSE, emits a CycloneDX 1.6 SBOM from Cargo metadata, and creates a SHA-256 manifest. The disposable Compose lab control plane signs that manifest through the normal digest API; OpenSSL verifies it and payload hashes before upload as a workflow artifact. It does not create a GitHub release, enrol with a CA, contact Sigstore or deploy anything. All Actions are pinned by full SHA and use GitHub-hosted runners.

The generated key is ephemeral and the manifest explicitly says `lab`. Its included public key enables integrity checks but does not independently authenticate the publisher; consumers must establish key/source trust themselves. This workflow makes no release-key custody, public-trust or certification claim. A production release process must use your reviewed HSM/policy/trust configuration under separate operational authorisation.

`python3 scripts/test_release.py` tests archive/SBOM packaging and payload tamper rejection with generated fixture binaries. The full Compose tool test separately verifies signing through the real local control plane and rejects a modified manifest. `scripts/verify_release.py <directory> --public-key <independently-trusted-PEM>` verifies signature and all listed payload digests.

## Old files

An administrator can have uploaded files deleted after a period, on the **Retention** page ([how it works](decisions/0008-retention.md)). The server looks once a minute. Backups keep deleted files until the backups expire, so take that into account when you promise a period. Postgres uses the freed space again but doesn't give it back to the disk.

## Upgrade

1. Back up the database, and keep the latest audit checkpoint or SIEM copy.
2. If you use the script portal, build the new sandbox image. An older one refuses file types it doesn't know, so they'd all end as "Couldn't finish".
3. Stop the previous server and run `brigalow-admin migrate` with the operator login. There are 20 migrations, and running it again is safe.
4. Start the new server. It checks every migration's checksum and won't start if one is missing or changed.
5. Turn on anything new, such as `programs = true`, only after that. Programs need migration 0019, and Office macros need 0018. Migration 0020 adds the **Retention** page, which deletes nothing until an administrator chooses a period.

On Azure, the [deployment tool](guides/azure-setup.md) does these in stages. Include every option you already use when you run the `app` stage, because leaving one out turns that feature off.

### Coming from migration 0009 or earlier

- **Provenance.** Generate and activate a separate online attestation key per policy. Create a replacement immutable policy with its UUID in `attestation_key`. Upgrade signing clients that parse immutable policy JSON, update workload rules, and independently distribute the attestation public key to consumers before switching policy IDs. Treat old envelopes as historical evidence subject to the shared-key limitation.
- **API credentials.** Reissue legacy tokens used with approval policies. Legacy pending API requests lack a verified issuer and must expire. Submit a new request with the replacement token. Newly issued tokens exclude their issuing human from decisions.
- **In-flight signing.** Reconcile pre-upgrade `gating` and `signing` rows against gate and HSM records. Migration leaves their dispatch fields empty. For new requests, a quick operation can return its final result directly. Slower work returns HTTP 202 and continues under the same request ID. Workers scan configured tenants and authenticated status reads can wake due work. Each gate commits its result before the next dispatch. A dispatch outstanding for ten minutes becomes `gate_interrupted` or `signing_outcome_unknown`. Inspect the latter against HSM audit before authorizing another attempt.

## Incident triage for the on-call operator

| Observation | Immediate action | Evidence required before resuming |
| --- | --- | --- |
| Unexpected signature or leaked CI token | Suspend the affected CI workflow, revoke the scoped API credential if applicable, close the release window and have a custodian disable the affected key. Isolate a suspect host through your infrastructure controls. | Preserve request IDs, verified issuer/subject, digest, policy ID, approvals, gates and HSM operation times. Compare the tenant export with an independently retained signed checkpoint. Determine which artifacts and consumers require action. |
| Pending request after a restart | Read the existing request by ID. Queued work can resume. A dispatched operation with an unknown outcome needs investigation. | Correlate the request and dispatch timestamps with gate, TSA and HSM records. Record the disposition before authorising a replacement request. |
| Audit verification fails or backup is older than the trusted head | Suspend signing and CA issuance. Preserve the failing export, signed checkpoint, trusted key and DB snapshot. Restore a copy in isolation. | Identify the first bad sequence or missing prefix. Reconcile newer revocations, credentials and window slots. Follow the recovery sequence above. |
| Readiness fails but liveness succeeds | Remove the instance from serving traffic. Check DB TLS, schema, runtime grants and authenticated HSM session. | Readiness returns 200 with production mode and signing available. Confirm a controlled test-policy signature under the intended provider before restoring release traffic. |

For a candidate release, record the commit, image digest, dependency audit results, acceptance run and independent review in the change record. Have the identity owner verify the exact issuer/audience and role mappings, the HSM custodian verify attributes and recovery on the target device, and the database owner demonstrate a restore against the externally retained head. Record who can halt signing and who can authorise its resumption. [Threat-to-test map](threat-model.md#operator-threat-map)
