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

A checkpoint is a signed record of the audit log's last entry. Keep it somewhere else, and you can later show that nothing before it was changed or removed.

It needs a key of its own that never signs files:

| Set-up | What you need |
| --- | --- |
| Your own HSM (`pkcs11`) | Nothing first. `init` makes a P-256 key on it |
| Azure Key Vault (`azure_key_vault`) | An HSM key made for this, listed in the settings with `purpose = "attestation"`. Any other purpose is refused, because that key could sign files. Never add it on the **Keys** page: once Brigalow knows it as a signing key, it can't make checkpoints |

We've tested Azure Key Vault with a stand-in only. `deploy.py` doesn't make this key or run the tool for you. Software and mock keys are refused.

Use separate settings for this tool. It uses the normal, limited database login, and only adds checkpoint records.

```sh
# Your own HSM:
brigalow-audit init --output audit-key

# Azure Key Vault:
brigalow-audit init --output audit-key --remote-key <key ID> --org <organisation ID> --project <project ID>

# Then, for either:
brigalow-audit checkpoint --org <organisation ID> --key audit-key/audit-key.json --output checkpoint-001
brig audit verify checkpoint-001/audit.jsonl \
  --checkpoint checkpoint-001/checkpoint.json --public-key audit-key/audit-public.der
```

Init emits only a public key and public HSM reference. Checkpoint creation reads a DB-clock head, verifies and exports the complete prefix, refuses if any earlier checkpoint in the database doesn't match it, signs a domain-separated canonical record, persists it, then writes public signature outputs. New events may arrive afterward; this checkpoint authenticates precisely its recorded prefix. Its payload binds version, organisation, sequence, entry hash, timestamp, key ID and algorithm. The offline verifier requires the exact prefix and independently supplied public key, rejecting suffix truncation, mixed tenants, wrong key and modified checkpoint. `brig audit verify` without checkpoint remains explicitly chain-integrity-only.

Retain the latest checkpoint outside the database and pin the audit public key through an independent trusted channel. A public key delivered alongside an untrusted replacement export does not establish authenticity. Offline verification cannot know a newer checkpoint was withheld unless the verifier already knows its expected sequence/head. Preserve keys/checkpoints through rotation and disaster recovery. If the tool says a checkpoint is saved but couldn't be written out, copy its record from `brigalow.audit_checkpoints` instead of making another. If it says to tell your IT security team, treat that as a security incident. Someone who can change the whole database could change its checkpoints too, so also check your own copies with `brig audit verify`. OpenSSL can verify `checkpoint.sig` over the SHA-256 digest of `checkpoint.bytes` using `pkeyutl -verify -pubin -keyform DER -pkeyopt digest:sha256` for the initial P-256 audit key.

## Backup and recovery

Back up Postgres with an operator-controlled, encrypted and access-restricted backup system. Include all schemas/migration history, organisations, policy/approval/window records, credential hashes, audit entries/checkpoints, uploaded files and what was read in them, people's access, and the optional CA issuance/revocation/CRL ledger. Back up non-secret configuration and public certificate/key-reference files separately. Protect DB passwords, HSM PINs, OIDC/session configuration and webhook secrets using your secret manager; never place them in repository fixtures or logs.

The HSM's keys remain in the HSM. Use only its supported operator backup/HA procedures; Brigalow provides no private-key export. Preserve stable token/backend IDs and key UUIDs. A DB-only backup cannot recover missing HSM keys. Lab software keys are intentionally ephemeral and are not a production recovery mechanism.

Recovery sequence:

1. Stop signing and CA issuance. Retain current externally stored audit checkpoints and CRLs. Restore into an isolated database using the owner role; restore restricted runtime roles/grants and verify TLS configuration.
2. Verify every audit chain and the latest independently retained signed checkpoint. Compare snapshot age, CA revocations, CRL numbers and consumed release-window caps against external evidence. An older DB snapshot can lose revocations or consumed authority; reconcile before enabling service.
3. Confirm every required HSM key reference resolves to the expected public key and remains sensitive/non-exportable. Do not silently generate replacements or select software keys.
4. Confirm pending approvals remain pending. Investigate interrupted `gating`, `signing`, CA issuance and CRL intents using backend/audit evidence. Never automatically repeat a possibly completed signature.
5. Reconcile credentials, policies, windows and configuration, then re-enable only the intended services. Test operator-owned recovery procedures periodically. Before you start Brigalow on the restored copy, run `brigalow-admin database-moved --org <UUID>` with the owner login for each organisation. It adds an audit entry that says where the copy starts, because its next entries reuse numbers that your SIEM already has.

`scripts/backup_restore.py` is a harness-only destructive drill. `scripts/e2e.sh --context <local-context>` invokes it against uniquely named disposable Compose resources. It dumps the generated test DB, restores a scratch copy, wipes only that scratch DB, restores again, verifies all audit chains/checkpoints and exact request states, and proves the restored HSM reference can sign a digest independently verified by OpenSSL. The source DB is never dropped. This does not test a vendor HSM backup or a production restore.

## Single-instance deployment and readiness

Use the [production reference](../deploy/production/README.md) for the container image, TLS Compose configuration, Helm chart, separate migration command and organisation bootstrap. Production startup requires a PKCS#11 or Azure Key Vault backend, configured identity and the exact applied migration set/checksums. The runtime cannot apply migrations or rewrite their history. `brigalow-admin` is a separate owner-only process; its credentials must never reach the server.

Only one server replica is supported. Pending OIDC state is process-local, so restart invalidates unfinished logins; authenticated sessions and signing intents remain in Postgres. Portal checks that a restart interrupts start again by themselves: straight away after a normal shutdown, and after two minutes if the server crashed. The audit log records each as `script.resumed`. Helm rejects additional replicas. A shared database alone does not provide login coordination or qualify vendor HSM failover. There is no exactly-once hardware-signature guarantee across crashes.

`/livez` checks process liveness; `/healthz` also checks Postgres and, in production, the logged-in HSM session or the key in Azure Key Vault. It asks Key Vault at most once a minute, about one key at a time. If one project's key is off there and another project has one that signs files, `status` stays `ok` and `"keys_off": 1` says how many are off. The log names them. Starting goes by the same rule, so if the server couldn't start again with the keys as they are, `/healthz` says `unavailable`. Keys for tests (`purpose = "test"`) don't count, on or off, unless only one project has keys that sign files. Then every key has to be on. It hears about a key that somebody has just turned off when a file needs it, or when its turn comes, which takes as many minutes as there are keys. An unavailable/busy HSM makes `/healthz` fail without signing. Since 1.98, the Helm chart and the Azure template use `/livez` for readiness. The server only starts listening once it has reached Postgres and the key. With several projects, that's every key, and it starts without one that's off or gone in the vault if another project has one that signs files. It doesn't start if the vault has the key and not the version in the settings. After that it keeps answering, so people can still read, stop files and disable a key while the HSM is away. Monitor `/healthz`. Vendor transport timeouts remain operator-owned because native calls cannot be forcibly cancelled safely.

The chart requires a digest-pinned provider image, runtime-only Secret and explicit egress rules. It supplies a default-deny NetworkPolicy, private ClusterIP service and restricted container. Projected secrets are copied into memory-backed regular 0600 files; changes require rollout. A real cluster must enforce the policy through its CNI and supply trusted TLS ingress. Local rendering and disposable Compose tests do not establish cluster or vendor-device readiness. We've run Brigalow on Azure, but not on a real cluster or with a vendor's PKCS#11 HSM.

### When the connection to an HSM is lost

This is about your own HSM, through PKCS#11. Each call to Azure Key Vault stands alone, so there's no connection to lose.

**Brigalow connects again by itself.** After the HSM restarts or the network breaks, the next thing that needs the HSM opens a new session and logs in with the PIN it was started with. That's a signature, a new key, turning a key off, or a check of `/healthz`. It looks for the token by its label each time, and there has to be exactly one. There's no setting for this, and nothing changes on an upgrade.

- **It waits at least five seconds after each try,** and there's only one at a time. Anything that needs the HSM in between fails straight away. An approved upload then waits, and is tried again after half a minute at first and up to ten minutes apart later, for 24 hours. A build's request fails, and the build has to ask again.
- **`/healthz` never waits for the HSM.** If the connection is gone, it says `unavailable` and starts a try in the background. So the first check after the HSM is back can still say `unavailable`, and a later one says `ok`. Some makers' libraries answer that check without asking the HSM. Then it can say `ok` until the next signature fails.
- **If a new session isn't enough, the next try restarts the maker's library too** (`C_Finalize`, then `C_Initialize`). Brigalow does that if nothing was signed and no key was made since the last try. The PKCS#11 standard says some libraries need it, and [Thales says so](https://thalesdocs.com/gphsm/luna/7/docs/network/Content/sdk/java/ha_recover_all_members.htm) for its Luna HSMs when all of them were away at once.
- **If the connection is lost while the HSM is signing,** the HSM may have signed already, so Brigalow doesn't ask again in that try. Nobody gets that signature, but the HSM's own log can show it. An upload is signed again later and keeps its one place in a release window. A build's request fails and its place stays used, so a limit on signatures still holds for everything that's given out. If the connection is lost while a key is being made, the HSM can keep a pair of keys that Brigalow doesn't list. Nothing uses it, and your HSM's administrator can delete it.

**A person is needed if the HSM refuses the PIN.** More tries could lock the account, so Brigalow tries once and then stops until it's restarted. It also stops if the HSM says that the account is locked or has one try left, or refuses the login with a code of the maker's own.

**If the HSM doesn't say why a login failed, Brigalow tries five times in all.** Some errors, such as `CKR_GENERAL_ERROR`, `CKR_FUNCTION_FAILED` and `CKR_DEVICE_ERROR`, can mean that the HSM is still starting, and some libraries may use them for a wrong PIN. The same goes for a connection that's lost during the login, because a library may close it after a wrong PIN. So Brigalow waits longer after each one: 5 seconds, 30 seconds, 2 minutes and 10 minutes. After the fifth in a row it stops until it's restarted, as it does for a refused PIN. Only a login that works starts the count again. Trouble before the login, such as no token or no session, doesn't count, and Brigalow keeps trying every five seconds or so.

- **After a long outage, this can mean that a person has to restart Brigalow,** if the library still opens sessions while the HSM is away and only fails at the login.
- **If your HSM locks the account after fewer than ten wrong PINs,** raise that to ten for Brigalow's account, if your rules allow it. Wrong PINs from people count too. If it has to stay at three, five tries are too many for a library that doesn't say when a PIN is wrong. Always stop Brigalow before anybody changes the PIN, and put the new one in before you start it. If the HSM reports that there's one try left, Brigalow stops by itself before it uses that one, but not every library reports it.

| The log says | What to do |
| --- | --- |
| **the connection to the HSM was lost; Brigalow connects again by itself** | Nothing yet |
| **can't connect to the HSM; Brigalow keeps trying** | Check the HSM and the network. `hsm_said` has the reason. It's logged again only when the reason changes |
| **connected to the HSM again** | Nothing. Check that `/healthz` says `ok` |
| **the HSM didn't accept the login and didn't say why** | Check whether the HSM is still starting. `logins` says how many there were in a row, and `wait_seconds` how long Brigalow waits now. If somebody changed the PIN, stop Brigalow straight away |
| **the HSM didn't accept several logins in a row and didn't say why, so Brigalow has stopped trying in case it's the PIN** | 1. Stop Brigalow. 2. Ask whoever runs the HSM whether it's working, and whether the PIN is right and not locked. 3. Put that right. 4. Start Brigalow |
| **the HSM didn't accept the login, so Brigalow has stopped trying** | 1. Stop Brigalow. 2. Read `hsm_said`. If it names the PIN, or says that the account is locked or has one try left, ask whoever runs the HSM what happened to the PIN. If it's a code of the maker's own, look it up first: it may be the network and not the PIN. 3. Put the right PIN in the secret file. 4. Start Brigalow |

Put the PIN right **before** you start Brigalow. Each start tries it once, so a platform that keeps restarting a server with a wrong PIN can lock the account. The log never has the PIN.

If a maker's library hangs, Brigalow can't stop it. `/healthz` says `unavailable`, nothing is signed, and somebody has to restart Brigalow. Set the library's own time limits so that it gives up by itself.

**We've only tried this with a software HSM (SoftHSM2), and not with any maker's HSM.** Before you rely on it, try these on yours with a test token: restart the HSM, cut the network for a few minutes, and change the PIN. After the PIN, check how many wrong tries the HSM counted. It should be one. If it's more, the library doesn't say when a PIN is wrong, and the limit of five is what protects the account.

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
3. Stop the previous server and run `brigalow-admin migrate` with the operator login. It applies the ones you don't have yet, and running it again is safe.
4. Start the new server. It checks every migration's checksum and won't start if one is missing or changed.
5. Turn on anything new, such as `programs = true`, only after that. Programs need migration 0019, and Office macros need 0018. Migration 0020 adds the **Retention** page, which deletes nothing until an administrator chooses a period. Migration 0022 adds holds for single files. After migration 0028, a signed file's period starts again each time a build collects it. After migration 0043, `brigalow-admin migrate` goes on for a while, to write down who sent each old request: about 40 seconds for 100,000 of them. Signing doesn't wait for that. If it's interrupted, run it again. This migration also needs nearly every table for a moment. It waits up to a minute for whatever is using them, and pages can take a second or two longer meanwhile. If it gives up, `brigalow-admin migrate` stops with code `55P03` and changes nothing. The database's own log names the table that was in use. Run it again, or stop the previous server first.
6. **Don't give out roles in projects while an old server is still running** on this database, such as a second copy, or one that hasn't stopped yet. A version before 1.122 doesn't know those roles. It fails a file that a team's approver approved, turns people in teams away at sign-in and emails administrators that they're waiting for access. Its emails about a stopped file also give the reason to people who have the same file in another project. Look first whether every old one has stopped.

**To go back to a version before 1.122,** take `group_projects` out of the identity file first (`--teams` on Azure), or the old server won't start. Migration 0043 changes the database, so you need the copy from before it. People who only have roles in projects can't get in on the old version. SOP 34 has the steps.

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
| Readiness fails but liveness succeeds | Remove the instance from serving traffic. Check DB TLS, schema, runtime grants and the HSM. Brigalow connects to an HSM again by itself, unless the log says that [it has stopped trying](#when-the-connection-to-an-hsm-is-lost). | Readiness returns 200 with production mode and signing available. Confirm a controlled test-policy signature under the intended provider before restoring release traffic. |

For a candidate release, record the commit, image digest, dependency audit results, acceptance run and independent review in the change record. Have the identity owner verify the exact issuer/audience and role mappings, the HSM custodian verify attributes and recovery on the target device, and the database owner demonstrate a restore against the externally retained head. Record who can halt signing and who can authorise its resumption. [Threat-to-test map](threat-model.md#operator-threat-map)
