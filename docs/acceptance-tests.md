# Acceptance tests

What has to be true before Brigalow is released, and the automated test that proves each one. "Run" or "Automation" says where to find it. Later sections explain how each group works.

| Where | What runs |
| --- | --- |
| GitHub, on every change | All of the automated tests: unit tests and web pages, `scripts/e2e.sh` with a real database, independent checks of signed files (AT-SCR-01, AT-PRG-01), the sandbox (AT-SCR-06), fuzzing, chart rendering and a secret scan |
| `scripts/e2e.sh`, on your own computer | The same full suite, before you push |
| By hand | [What Windows and Office do](#tested-by-hand) with signed files |

Integration tests use `deploy/dev/compose.yml` (Postgres + SoftHSM2) and run with `cargo test --workspace --features integration`. Use `scripts/e2e.sh --context <local-context>` to generate credentials and TLS keys, start Compose, set the test environment, run integration and end-to-end tests, then clean up. Missing integration configuration fails rather than silently skipping tests. None of these need a real CA, a cloud account or a purchased certificate.

Verification uses independent tools where possible (OpenSSL and `osslsigncode`), so we aren't only testing our code against itself.

## Operations and config

- **AT-OPS-01 Secrets stay out of logs and config.** Start the server with an HSM PIN and DB password from env. Trigger an error path that logs config. Assert neither value appears in stdout, stderr or `/debug` output. CI runs a secret scanner (for example gitleaks) over the repo and fails on findings. Run: `crates/brigalow-server/tests/redaction.rs`, CI job `secrets`.
- **AT-OPS-02 Rate limiting.** 200 requests in 1 s from one credential: requests beyond the configured limit get HTTP 429 and an audit entry; other credentials unaffected.
- **AT-OPS-03 Backup and restore.** Dump DB, wipe, restore; audit chain verifies; pending requests still pending; HSM key handles still resolve.
- **AT-OPS-04 Owner bootstrap and schema readiness.** Released admin CLI migrates a fresh DB and repeats safely; organisation and project provisioning, by UUID and name, is atomic/idempotent and conflicting names reject. Restricted runtime cannot use owner tools or change migration history; missing/changed schema checks fail. Automation: `scripts/production_test.py::bootstrap`, `crates/brigalow-store/tests/admin.rs`, embedded-migration parity unit test.
- **AT-OPS-05 Production reference.** Build the real non-root production image; assert no compiler or test HSM. Missing backend/provider startup fails. A disposable test-provider target runs production mode through the real pinned TLS proxy with read-only filesystems, dropped capabilities, body/rate limits and generated-secret redaction. Reject mutable image tags and unsafe configuration permissions through the production entry point; validate Compose syntax and Helm single-replica/network-policy refusals. Automation: `scripts/production_test.py::qualify` via the full Compose gate, `scripts/test_helm.py`.

## Audit

- **AT-AUD-01 Chain integrity.** Append 1,000 entries, export JSONL, `brig audit verify` passes. Change one byte in entry 500, verify fails and names seq 500. Delete entry 10, verify fails.
- **AT-AUD-02 Checkpoints.** Checkpoint signature verifies with the audit public key using `openssl pkeyutl -verify`; tampering with the checkpoint hash fails verification. App DB role has no UPDATE/DELETE on `audit_entries` (assert via `information_schema.role_table_grants`).

## Tenancy

- **AT-TEN-01 Isolation.** Two orgs, A and B, each with a project, key, policy and request. For every API route, a credential from A addressing B's object IDs gets 404 (not 403, to avoid existence leaks) and no data. Generated from the route table so new routes are covered automatically.

## Identity

- **AT-ID-01 Human OIDC.** Against a local test IdP container, sign-in with PKCE works; a token with wrong `aud` or expired `exp` is rejected; group claim maps to the configured role.
- **AT-ID-02 Workload OIDC.** With a local JWKS server, a correctly signed CI token matching a submitter rule is accepted. Rejected: unknown issuer, bad signature, `alg: none`, wrong audience, expired, claim mismatch on repo, ref or environment.
- **AT-ID-03 Replay.** Reusing a request ID returns 409. A token past expiry is rejected even if previously accepted.
- **AT-ID-04 Command-line sign-in.** Off unless configured. A token from an approved client gives the same actor as that person's browser sign-in, and a normal CSRF-protected session of at most one hour. Rejected: bad signature, wrong issuer or audience, unapproved client, missing scope (including ID and app-only tokens), missing stable ID, expired, future-dated. Startup fails if the routes could give one person two identities.
- **AT-ID-06 GitLab pipelines.** With a local stand-in for GitLab, a job on a protected branch that matches its rule is let in, and its project, branch and pipeline number are recorded. Refused: an unprotected branch, a tag with the same name, a merge request, and another project. A rule that names GitHub's claims never matches GitLab's.
- **AT-ID-07 Azure DevOps pipelines.** Its identities all have one fixed audience, so the server won't start unless a rule names the organisation, project, pipeline, repository and branch. With a stand-in that sends what a real one does, only that pipeline gets in. Refused: another pipeline, project, repository, branch, pull request or organisation, a service connection, and any other issuer that uses the same audience. Two pipelines with one name stay separate.
- **AT-USR-01 Users.** Someone without a role gets no session and appears for administrators. Giving a role lets them in with exactly that role. Refused: changing your own access, giving a custodian role, a missing CSRF token, and anyone who isn't an administrator. Changes and blocks end open sessions at once, and a block wins over a role from a group. Run: `crates/brigalow-server/tests/support/operate.rs`.
- **AT-HELP-01 Guides.** Everyone who's let in can read the guides, with the ones for their role first; signed-out people get 401. Every button, link and status a guide names exists on a real page, every status is explained, and the fixes for blocked scripts use the scanner's own words. A person's page shows roles from sign-in groups apart from the ones that can be changed there. Run: `crates/brigalow-server/src/ui_tests.rs` and `crates/brigalow-server/tests/support/operate.rs`.
- **AT-REP-01 Signing report.** On real Windows, in PowerShell 5.1 and 7, `Get-SigningReport.ps1` gives the right result for signed, unsigned, changed and untrusted scripts, each kind of macro signature, UTF-16 files, odd names, and names Excel would run as a formula. It lists folders it can't open, doesn't follow links, touches no original, and refuses to replace a report or fill a folder that isn't empty. Run: `scripts/windows/test_report.ps1`, on a computer you can throw away.
- **AT-LOG-01 Audit log page.** Administrators and auditors can read, search and download it; others get 403. The evidence download passes `brig`'s verifier and includes its own export. Spreadsheet cells can't run formulas. Run: as AT-USR-01.
- **AT-SIEM-01 SIEM delivery.** Splunk, HTTPS and syslog over TLS each receive every entry once and in order after an outage. The SIEM page is for administrators and auditors, and only administrators can send a test entry. Nothing counts as sent while the SIEM is down, refuses the token or shows an untrusted certificate, and the reason is recorded. Run: as AT-USR-01.
- **AT-MAIL-01 Email.** While Graph refuses, nothing is sent or lost, the page says why, and only one person is tried. Afterwards each reviewer gets one message covering everything that needs them, once, with a link to sign in and times in the organisation's zone. Authors, blocked people and people without an address aren't written to about reviews. Reminders leave out what's been decided. Run: `crates/brigalow-server/tests/support/alerts.rs`.
- **AT-MAIL-02 A mailbox in another tenant.** Brigalow swaps its managed identity's token for one from the mailbox's tenant, sends with that one and reuses it. Until that tenant approves the app, or if it refuses the sign-in, nothing is lost and the Email page says which. Run: as AT-MAIL-01.
- **AT-INTEL-01 Threat lists.** Every way a TAXII 2.1 feed can fail leaves the last copy in place and says why. A feed's password is read from Key Vault on every update, and a missing, refused or changed one behaves the same way. All pages arrive, and it carries on from there. Withdrawn and changed entries stop matching, other organisations see nothing, and patterns that need several things together aren't used. ATT&CK techniques explain findings, are never compared with, and disappear when MITRE retires them. In the portal, each script says whether indicators were found, none were, or addresses weren't compared. A listed address or file is blocked, a name under a listed domain goes to a reviewer, and a signed script that's listed later can't be downloaded until the entry is ignored. Run: as AT-MAIL-01 and AT-SCR-02.
- **AT-ID-05 Names and sign-in address.** Two people with one name stay two actors, and both show their login. Hostile names are cleaned and escaped, a changed name replaces the old one, and names don't cross organisations. The site root offers sign-in or takes a signed-in person to their organisation, and names no organisation when there are several. A signed-out browser that opens a page goes to sign-in and back to that page, and never to another site or organisation. Background requests and refused session cookies aren't redirected. Signing out doesn't sign anyone back in. Run: `crates/brigalow-server/tests/support/people.rs`.

## Keys and certificates

- **AT-KEY-01 Mode guard.** In `production` mode, configuring the lab software backend fails at startup with a clear error. In `lab` mode, binding a software key to a `release` policy fails.
- **AT-KEY-02 Algorithm policy.** Generating RSA-2048 or requesting SHA-1 digest signing is rejected by default policy; RSA-3072, P-256 and Ed25519 (where the backend supports it) succeed.
- **AT-KEY-03 Non-exportable.** Generate a key on SoftHSM2. Assert `CKA_EXTRACTABLE=false` and `CKA_SENSITIVE=true`. Assert no API route returns private key material (route table scan + response schema check).
- **AT-KEY-04 Keys and policies pages.** Only custodians, administrators and auditors can open them. Only a custodian can add, activate, disable or retire a key, or open a release window. Only an administrator can create a policy. A form with a mistake says what's wrong, saves nothing and keeps what was typed. Disabling and retiring ask first. If the HSM doesn't confirm, the page says so. A certificate that renews itself never causes a warning.
- **AT-CERT-01 CSR and import.** Generate CSR from HSM key; sign it with a test CA made by OpenSSL in the test; import chain; Brigalow validates it. Importing a cert whose public key doesn't match the HSM key is rejected.
- **AT-CERT-02 Trust tier labelling.** A chain to a configured private anchor is labelled `private`. A chain to no configured anchor is labelled `untrusted` and cannot be bound to a `release` policy. Nothing is ever labelled publicly trusted by Brigalow itself.

## Policy and signing

- **AT-POL-01 Purpose binding.** Release key on test policy: rejected at bind time. Direct DB tampering to force it: rejected again at sign time.
- **AT-POL-02 Submitter claims.** Policy allows `repo=acme/app, ref=refs/heads/main, environment=release`. Same token with `ref=refs/heads/feature-x` is rejected with an audit entry naming the failed claim.
- **AT-POL-03 Unknown policy or project.** Returns 404, logs an audit entry, never signs.
- **AT-SIGN-01 Raw signature.** `brig sign --policy test --format raw file.bin` produces a signature that `openssl pkeyutl -verify` accepts with the exported public key. The server receives only the digest (assert request body size and content in a test hook).
- **AT-SIGN-02 Detached CMS.** `brig sign --format cms` output verifies with `openssl cms -verify -binary -content file.bin -CAfile test-ca.pem`.
- **AT-SIGN-03 Timestamp.** With a local test TSA, the CMS carries an RFC 3161 token; `openssl ts -verify` succeeds against the TSA cert. A TSA that's busy is asked up to four times within a minute, without using the signing key again. If it's still down and `timestamp=required`, signing fails and nothing is returned.
- **AT-VER-01 Checking signed files.** `brig verify` accepts a script, workbook, program, control, installer and separate signature that Brigalow signed. Refused: changed contents, anything added after the signature or hidden beside it, an installer with parts moved or something added to its end, a signature made for another kind of file, an older macro signature, an expired certificate without a checked timestamp, and an issuer that isn't the one given. A timestamp never extends a certificate marked for lifetime signing.

## Approvals and release windows

- **AT-APR-01 k-of-n, deny wins.** Policy needs 2 of 3. One approve: still pending. Second approve: signed. New request: one approve then one deny: rejected, no signature.
- **AT-APR-02 Exclusions.** The requester and key custodians cannot approve (403 from API, button absent in UI, and rejected in core if called directly).
- **AT-APR-03 Expiry.** Request with 2-minute expiry (test override) and no decisions moves to `expired`; a late approval is rejected.
- **AT-APR-05 Webhooks.** A separate Python receiver checks the signature on every event. Each has seven fields and nothing about people or files. A receiver that's down or slow never stops or delays signing, and the failure is in the audit log. Redirects aren't followed, and another organisation's events never arrive.
- **AT-REL-01 Window.** Offline key with a window 10:00-10:30: signing at 10:31 is rejected; inside the window succeeds.
- **AT-REL-02 Cap.** Window with cap 5: 20 concurrent sign requests yield exactly 5 signatures and 15 rejections.

## Gates and attestation

- **AT-GATE-01 Fail closed.** Gate returns pass: signed. Gate returns fail: rejected. Gate times out or returns a bad HMAC: rejected.
- **AT-GATE-02 Hash validation gate.** Reference gate rebuilds a fixture deterministically and compares digests; mismatch rejects.
- **AT-ATT-01 Provenance.** Produced DSSE envelope verifies with the dedicated attestation key; the in-toto subject digest equals the signed digest; builder and source fields come from verified OIDC claims, not request metadata.

## Integrations and CA

- **AT-INT-01 Tool compatibility.** In CI on Linux: osslsigncode signs a test PE through the PKCS#11 module and `osslsigncode verify` passes against the test CA; cosign signs and verifies a blob; GPG signs and verifies a file.
- **AT-CA-01 Short-lived certs.** Private CA issues a leaf valid for 72h with the configured profile OID; a CMS signed then timestamped still verifies after a simulated clock 5 days later.
- **AT-CA-02 Revocation.** Revoke one day's leaf; CRL lists it; verification of a signature made with that leaf fails with CRL checking on; other days' signatures still verify.
- **AT-PUB-01 Remote CA backend (mock).** Against a mock CSC-style API, credential listing, authorisation and hash signing work end to end; no real endpoint is contacted (network egress blocked in the test).

## Web

- **AT-WEB-01 Browser safety.** Every state-changing form rejects requests without a valid CSRF token. Responses carry a CSP with no `unsafe-inline` script, `X-Content-Type-Options: nosniff`, and cookies flagged `Secure; HttpOnly; SameSite=Strict`. Template output escapes `<script>` in project names.

## Phase 0 automation

- AT-OPS-01: `crates/brigalow-server/tests/redaction.rs` starts the real binary with generated environment secrets, forces a database startup error and checks both output streams. Config unit tests cover strict parsing, env precedence, secret-file permissions and symlink/source rejection. `scripts/e2e.py` checks live `/healthz` and absent `/debug` responses, lab labelling and database failure. CI job `secrets` scans full git history with checksum-pinned gitleaks and redacted findings.
- AT-AUD-01: `crates/brig/tests/audit.rs` verifies 1,000 entries through the CLI, rejects a one-byte change at seq 500 and deletion at seq 10, and cross-checks SHA-256 with OpenSSL. Store integration persists 1,000 entries and exports them in 137-entry pages; the end-to-end harness repeats the CLI tamper checks on that database-backed export.
- AT-TEN-01 (store level): `crates/brigalow-store/tests/foundations.rs` covers every object lookup kind in both tenant directions, pool reuse, RLS without query filters, cross-tenant inserts/references, restricted grants, rollback on failed audit insertion and concurrent chain appends. Key/policy/request rows are metadata placeholders; their feature semantics and API isolation are covered by later phases.
- AT-AUD-02: see Phase 8 below.

## Phase 1 automation

`crates/brigalow-server/tests/identity.rs`, under the integration feature, exercises the actual axum router against the HTTPS Compose IdP/JWKS and real Postgres. AT-ID-01 covers PKCE, browser-bound single-use state, nonce, audience, expiry and mapped group permissions. AT-ID-02 covers valid workload claims, unknown issuer, signature/algorithm attacks, audience/expiry/nbf and repository/ref/environment/workflow mismatches. AT-ID-03 rechecks expiry after a prior success and rejects duplicate project request IDs with 409. AT-ID-04 signs one person in through both routes with different `sub` values and asserts one actor, then tries each rejected token. AT-WEB-01 covers CSRF, cookie attributes, CSP, nosniff and Askama escaping. AT-TEN-01 generates object and mutation route checks from the registries used by router construction. API-token tests assert hashed storage, scope, expiry requirement and revocation. Pure RBAC tests enforce custodian separation.

## Phase 2 automation

`crates/brigalow-crypto/tests/custody.rs` generates all keys at test time. Default tests verify software RSA-3072/P-256/Ed25519 signatures and CSRs with OpenSSL, issue temporary OpenSSL CA leaves, and check matching keys, configured/unconfigured anchors, signature corruption and expiry. The Compose SoftHSM image builds the same Rust client on Linux and runs `pkcs11-tests` against its disposable token: sensitive/non-extractable attributes, independent verification and disable enforcement. Missing HSM settings fail this dedicated suite. `integration` does not load a Linux module on the host; the harness always runs the container test separately.

`config::tests::at_key_01_startup_guard_and_no_fallback` covers production software refusal and HSM errors without fallback. The server integration lifecycle test covers generated lab labels, release refusal, custodian permissions, all registered key mutation routes for cross-tenant access/CSRF, public-only response fields, invalid chain rejection, lifecycle audit and stale writes after retirement.

## Phase 3 automation

The crypto custody suite independently verifies detached CMS from both software and SoftHSM keys with OpenSSL. `tests/timestamps.rs` obtains generated-key OpenSSL RFC 3161 replies and rejects nonce/imprint/signature/trust/time attacks. Server integration drives `brig sign` as a real process over a loopback HTTPS proxy into axum, captures request bodies to prove digest-only transport, and verifies raw/CMS/timestamp files with OpenSSL. It exercises purpose binding at creation and after direct policy tampering, unknown IDs and replay, CSRF and cross-tenant routes, verified workload claim rejection with named audit reason, and required TSA failure with no persisted or returned signature.

## Phase 4 automation

Core tests exercise the exact two-minute approval deadline and half-open 10:00–10:30 window. Server integration covers AT-APR-01–03 and AT-REL-01–02 through the actual axum router/Postgres: individual 2-of-3 approval, deny, duplicates, requester and combined custodian exclusions, missing buttons, HTML escaping/CSRF and successful form submissions, durable expiry, and late decisions. Twenty concurrent requests against cap five produce exactly five signatures and fifteen denials. A window expiring during review is rechecked at final approval. Route-registry tests cover tenant isolation. A generated-secret loopback HTTPS receiver independently verifies notification HMAC with Python, checks minimal tenant-bound payloads, and proves redirects are not followed or treated as approval.

## Phase 5 automation

`at_gate_01_02_and_att_01_signed_checks_and_claim_bound_provenance` uses real axum/Postgres plus a generated-secret HTTPS Python gate. AT-GATE-01 covers pass, fail, timeout, bad HMAC, replayed nonce, mismatched digest, oversized signed response and redirect. A counting backend proves failures make zero signing calls; they have no output and no `request.signing` audit transition. AT-GATE-02 executes the reference deterministic fixture builder and rejects mismatching digests. AT-ATT-01 mints a real local-JWKS workload token, injects conflicting user metadata, and checks that subject/source/builder fields derive only from the signed digest/verified claims. Independent Python reconstructs DSSE PAE and OpenSSL verifies the attestation-key signature and rejects the artifact key and tampered payloads. Missing workload claims cannot be replaced by metadata.

## Phase 6 automation

`at_int_01_native_tools_through_remote_pkcs11` runs in the Linux tools container, reached by the full Compose harness. It creates a policy/key/certificate using the real router, exposes HTTPS locally, and drives OpenSSL, osslsigncode, jsign, cosign and GPG through the compiled module. OpenSSL verifies raw signatures, osslsigncode independently verifies both PE signers, and cosign/GPG verify their outputs. SHA-1 and private-key read attempts fail. Captured submissions contain digests only. A generated JWKS token and local mock GitHub mint endpoint exercise the action wrapper and real CLI; OpenSSL verifies its result. The tools container has no external egress. Provider unit tests reject malformed DigestInfo and invalid ABI buffers; action unit tests cover audience, redirect refusal and credential isolation.

## Phase 7 automation

`crates/brigalow-crypto/tests/private_ca.rs` covers AT-CA-01/02 using generated software lab keys and, separately in the SoftHSM container, HSM-held issuer/leaf keys. OpenSSL checks certificates, signed CRLs, one serial revoked while the next day's leaf remains valid, and timestamp-backed CMS validation at an authenticated historical time after a simulated five-day advance. Ordinary future-time validation must reject the expired leaf. The operator tool container runs the real `brigalow-ca` command across fresh processes against Postgres/SoftHSM, verifying issuer persistence, duplicate-day refusal, committed-output recovery and CRL publication. Store integration proves role separation, tenant isolation, ten concurrent reservations yielding one success, immutable profiles, cancellation of interrupted intents and refusal of stale CRL snapshots. All keys/secrets are ephemeral; tool runtime has no external egress.

## Phase 8 automation

AT-OPS-02 dispatches 200 concurrent real-router requests within one second: with a 100-request window exactly 100 succeed and 100 receive 429, a second credential succeeds, and one exhaustion event is audited. Postgres persists budgets across router instances. AT-OPS-03 runs `scripts/backup_restore.py` inside the full Compose harness: scratch-only wipe/restore, every tenant audit chain and checkpoint preserved, pending requests unchanged and restored HSM handle independently verified by OpenSSL.

AT-AUD-02 is covered by `crates/brig/tests/checkpoints.rs` (RSA/P-256/Ed25519, wrong key, tampered checkpoint and suffix truncation) and the Linux operator tool test (dedicated HSM audit key, persisted checkpoint, real offline CLI and OpenSSL `pkeyutl` verification with tamper rejection). Existing DB tests assert no UPDATE/DELETE on audit entries; checkpoint records receive SELECT/INSERT only. Five parser fuzz targets run for a bounded time in hosted CI. Single-instance Helm lint/render/unsafe-config refusals and release SBOM/package/payload-tamper tests run without deployment; the native tool suite signs a release manifest through the actual lab control plane.

## Phase 9 automation

AT-PUB-01 runs `tests/support/csc.rs` through the Linux tools acceptance suite. The real router/Postgres registers an operator-scoped remote reference, creates policy and signs a locally hashed artifact through generated-key CSC list/info/authorize/signHash endpoints. OpenSSL independently verifies output. Tests reject production mode, non-loopback origin, wrong certificate pin, foreign organisation/project references, policy denial, expired or denied authorisation, wrong/multiple signatures, redirects and oversized replies. Duplicate registration must not disable the original key. Failure outputs are absent in HTTP and persistence; disabled keys and policy denial cause no remote call. Captured public observations prove digest-only payloads. The runtime network blocks external egress; all credentials/keys are generated.

## Client and identity boundary regressions

AT-ID-02/03 covers a signed token with the tenant as its sole audience, including a single-element array, and rejection of additional audiences. AT-POL-02 checks that a refused fingerprint names the failed claim, and that asking again for another policy or on another route adds no entry. AT-SIGN-01/03 additionally exercises CLI selector and sidecar checks through `cargo test --locked -p brig --bin brig`. The local first-signature guide runs the HTTPS/OpenSSL signing acceptance case against disposable services. [Getting started](getting-started.md)

## Dependency remediation regressions

AT-ID-01/02 additionally reject signed tokens with invalid nonce, issued-at/azp/multiple audiences, unsupported critical/type headers and incompatible/duplicate JWKS entries. Root and fuzz lockfiles pass `cargo audit --deny warnings` without exceptions in the dependency-audit workflow. Image tests use only generated local test credentials, never vendor devices or production services.

## Script portal, Office macros and programs

- **AT-SCR-01 Independent verification.** Signed scripts in every accepted encoding verify with `osslsigncode`; changing one byte fails; a signature can't be attached to another script. Run: `crates/brigalow-crypto/tests/authenticode.rs` with `--features tool-tests`.
- **AT-SCR-02 Clean script.** Upload through the browser form is scanned and signed; the download contains the exact upload plus a signature. Other submitters get 404 for the script and for its request. Run: `crates/brigalow-server/tests/support/intake.rs`.
- **AT-SCR-03 Review.** A medium-risk script waits for approval, its author can't approve it, and untrusted text is escaped. The reviewer gets a Review link and a count; the author sees why they can't approve it and who can.
- **AT-SCR-04 No bypass.** A direct digest request with an intake policy gets 403, and an intake key can't be bound to another policy purpose.
- **AT-SCR-05 Fail closed.** Malware, a sandbox failure and a replayed report never create a signing request. Disabling the key stops downloads.
- **AT-SCR-07 Reasons.** A rejection without a reason, or with one that's blank, invisible or over 1,000 characters, is refused and decides nothing. Afterwards the author sees the escaped reason, who decided and when, on the script's page and in the list, and the first decision stands. Decisions can't be changed or removed by the runtime role. Upgrading fills in earlier decisions from the audit log. Every way a script can end says why, when and what to do next, and a fault is never blamed on a reviewer. Run: `crates/brigalow-server/tests/support/intake.rs`, `crates/brigalow-store/tests/foundations.rs` and `crates/brigalow-server/src/ui_tests.rs`.
- **AT-SCR-08 Size, search and file types.** A 3 MB script is signed and its original downloads unchanged; one over 20 MB is refused with the limit. Search covers every upload. Someone limited to certain file types is told why others are refused. The sandbox test also checks two scripts of nearly 20 MB, and that 400 small findings can't hide a serious one. Run: `crates/brigalow-server/tests/support/intake.rs` and `deploy/sandbox/test_sandbox.py`.
- **AT-SCR-10 Line endings.** A script with any Mac or Linux line ending is signed unchanged, and its page says that saving the signed copy can stop it running. The uploader sees that from the start. Anyone else sees it only once there's a signed copy, and nobody sees it for malware or a deleted file. After several uploads, the list names the ones affected, and only to whoever uploaded them. A pipeline gets a warning with a code in the answer to its upload. Run: `crates/brigalow-server/tests/support/intake.rs` and `cargo test -p brigalow-server --lib line_endings`.
- **AT-SCR-11 Pipelines without a token.** With a short-lived identity from a trusted pipeline, a harmless script is signed and a risky one waits for a reviewer. The identity can expire while the script is checked, and a new one for the same pipeline carries on. Another trusted pipeline can't see the script, and another repository or branch is refused. The Azure deployment refuses a GitHub rule that isn't exact. Run: as AT-SCR-02, and `python3 deploy/azure/test_pipelines.py`.
- **AT-SCR-12 Refused pipelines.** The audit log says which pipeline was refused, why and which run: another repository or branch, an expired identity, one made for something else or lasting too long, or an API token that was turned off. Trying again within the hour adds nothing. A forged identity or a made-up token is refused without an entry. After 50 in an hour, one entry says there were more, and they're still refused. Run: as AT-SCR-02, and `cargo test -p brigalow-server --lib refused`.
- **AT-SCR-09 Pipelines.** With an API token for either portal policy, a risky script waits for a reviewer and the token can download it once it's approved, and a harmless one is signed. A token for any other policy can't get a portal signature. Run: as AT-SCR-02.
- **AT-MAC-01 Macros need a person.** A workbook with nothing suspicious still waits for a reviewer, who sees every module and the text in its forms. The author can't approve it. Once approved, the download reads the same as the upload, has one new signature and no old one, and is identical every time. What a reviewer downloads is text, never a file that could run. Run: `crates/brigalow-server/tests/support/macros.rs`, and `crates/brigalow-crypto/src/office` for what the signature covers.
- **AT-MAC-02 Macros refused.** A dangerous macro is blocked without a signing request. Files with a password, an old format, no macros, macro sheets, a whole-document signature or a name that doesn't match are refused, and each says what to do. So is any file that could be read two ways. Run: as AT-MAC-01.
- **AT-MAC-03 Macros are a choice.** They're off unless a project turns them on, and an administrator can limit who uploads them. Turning them off keeps what's already signed. Run: as AT-MAC-01.
- **AT-MAC-04 Agreement with Office.** Brigalow works out the same hash as Microsoft's own tool for four files made in Office 2024, one with a form. Run: `cargo test -p brigalow-crypto --lib agrees_with_office`. To check other files, point `BRIGALOW_OFFICE_SAMPLES` at a folder of them. Opening signed files in desktop Office is [tested by hand](#tested-by-hand).
- **AT-PRG-01 Programs verify independently.** `osslsigncode` accepts signed programs, libraries and installers, and rejects each after one byte changes. None can be signed twice, or carry another file's signature. Run: `cargo test -p brigalow-crypto --features tool-tests,samples --test authenticode`.
- **AT-PRG-02 Programs need a person.** An upload that doesn't say where it came from is refused. One with nothing suspicious still waits for a reviewer, who sees where it came from and what can be read in it. The author can't approve it. A file that's already signed is refused, naming who signed it. Run: `crates/brigalow-server/tests/support/programs.rs`.
- **AT-PRG-03 Programs refused.** An installer that runs a hidden command is blocked without a signing request. Damaged files, wrong names, drivers and archives are refused, and each says what to do. Run: as AT-PRG-02.
- **AT-PRG-04 Programs are a choice.** They're off unless a project turns them on, and an administrator can limit who uploads them. Run: as AT-PRG-02.
- **AT-SCR-13 Nothing risky is signed without a person.** 242 short scripts, each with a known right answer: harmless ones pass, and ones that change something, run other code or reach another computer need a reviewer or are blocked. They include decoy functions, methods called by name, disguised names and types, changes made through a property, and module manifests that load programs. Run: `pwsh -File deploy/sandbox/test_rules.ps1`, and `python3 deploy/sandbox/test_sandbox.py --context <context>` for the same in the real sandbox.
- **AT-FLD-01 Who can use a folder.** Only a submitter can start one, and only its owner can add to it or say it's finished. Reviewers, administrators and auditors can look. Other submitters and other organisations get the same answer as if it didn't exist. A missing CSRF token is refused. Run: the full suite.
- **AT-FLD-02 Nothing is lost or hidden.** Each file is checked by itself. Identical copies share one upload. Files that are already signed, too big, unreadable, badly named or of a kind that can't be signed are listed with a reason. A folder isn't finished until the browser gets to the end. Run: as AT-FLD-01, and `cargo test -p brigalow-core --lib path`.
- **AT-FLD-03 Each file has its own decision.** The folder's page has nothing to approve with. An author can't approve their own file. A file can't be replaced or dropped while someone is deciding on it. Run: as AT-FLD-01, and `cargo test -p brigalow-server --lib folders`.
- **AT-FLD-04 Signed copies and the report.** The `.zip` has only signed files, in their own folders, each the same as downloading it alone. The report lists every file, and nothing in it can run as a formula. Run: as AT-FLD-03.
- **AT-FLD-05 Carrying on.** Only files that are new, changed, were left out or couldn't be finished are sent again. Putting signed copies back changes nothing. Someone uploading one file isn't held up by a folder. Run: as AT-FLD-01.
- **AT-FLD-06 Email.** A folder is one message a day for each reviewer, however many files it has, and one for its owner at the end. Run: as AT-FLD-01.
- **AT-FLD-07 Without a browser.** An API token can send a folder under the same rules. It can't approve anything, download a file that's still waiting, or tell that another token's folder exists. Run: as AT-FLD-01.
- **AT-FLD-08 The sending script.** `Send-ForSigning.ps1` saves signed copies in the same folders, can be stopped and run again, sends nothing twice, splits a big folder, waits while Brigalow is busy, never shows its token and never changes an original. It can also sign in as a person through the Azure CLI, and does so again when the session ends. Run: `scripts/windows/test_send.ps1`, in Windows PowerShell 5.1 and PowerShell 7.
- **AT-SCR-14 A container that fails.** On Azure, a sandbox that doesn't start within 3 minutes is replaced, up to twice. One that fails during a check is replaced once. A failed check never becomes a clean result. Run: unit tests in `crates/brigalow-server/src/scanner.rs`.
- **AT-SCR-15 A restart.** Files a server was checking, or had waiting, are checked again from the start by the next one: straight away after a proper shutdown, and two minutes after a crash. A server never takes a file another one says it has. After three interrupted starts, the file fails. Run: as AT-SCR-02.
- **AT-SCR-16 What changed.** A reviewer sees each line that's different since the last signed version with that name, and who approved it. If nobody read that version, it says so. A version that a person rejected since then is shown with the reason. Someone who only submits sees their own versions, and isn't told there are others. Files in folders are compared with the same place. A changed letter that looks the same, a hidden character and a line too long to show are all pointed out. Run: as AT-SCR-02, and unit tests in `crates/brigalow-server/src/changes.rs`.
- **AT-KEY-05 A second script key on Azure.** `new-key` adds one next to the key in use, can be run again after a problem, and refuses a name that's been used before. `finish-key` leaves only the new one. Run: `deploy/azure/test_deploy.py`. [Rehearsed on Azure](proof/key-change/README.md).
- **AT-RET-01 Choosing a period.** Nobody has chosen one to begin with, and nothing is deleted. Only an administrator can choose, auditors can look, and others get 403. A missing CSRF token, and anything but a whole number from 7 to 36,500, is refused. Run: `cargo test -p brigalow-server --lib retention`, and the full suite.
- **AT-RET-02 A day's wait.** A choice starts 24 hours later, and saving the same one again doesn't put it off. Administrators are emailed once. Until it starts, the website's own database login can't erase a file, change one, or make the choice start sooner. Run: the full suite.
- **AT-RET-03 Only old files go.** A file goes when its period ends, counted from when it was signed or closed, not from the upload. One still waiting for a reviewer stays, however old. The page, findings and audit log stay, with an entry for each file. Downloads answer 410. Emptying the boxes stops it straight away. Run: the full suite.
- **AT-RET-04 Holds.** A file on hold isn't deleted, however old, even by the website's own database login. Only an administrator can place or end a hold, and only with a reason. Ending one takes a day, can't be backdated, and putting it back works at once. Administrators and auditors can see it. The uploader and other organisations can't. A file that's gone can't be held.
- **AT-AZS-01 Replaced certificates.** With a signer that changes its certificate for every signature, each request keeps the certificate that made it, and OpenSSL verifies the CMS output. Refused: an uploaded certificate, an unconfigured root, another customer's profile under the same root, and our profile under another root. Run: `crates/brigalow-server/tests/support/managed.rs`. The Azure protocol, and the rules for issuers with and without a usage list, are tested against a local stand-in in `crates/brigalow-crypto/src/artifact_signing.rs`.
- **AT-SCR-06 Sandbox.** With no network and no added privileges, the sandbox records process, network and file activity, times out hung scripts, detects EICAR, and hides its token and evidence from the sample. Every code rule has a positive case, including Windows-only actions that do nothing on Linux. Run: `python3 deploy/sandbox/test_sandbox.py --context <context>`.

## Tested by hand

These need real Windows, Office or Azure, so no automated test covers them. Repeat the ones that apply when you change how files are signed.

| What | Last done | Results |
| --- | --- | --- |
| Five people using the site from start to finish, and Windows running or refusing signed, unsigned and altered scripts, programs, installers and a workbook | 24 December 2026 | [Windows test](proof/windows-lab/README.md) |
| Signed macros in Excel, Word and PowerPoint 2024, for all eight file types | 24 December 2026 | [Office macros](proof/office-macros/README.md) |
| Macros in Microsoft 365 Apps on Windows 11: Excel files, and Excel and PowerPoint add-ins. The rest needs a licence | 24 December 2026 | [Microsoft 365 Apps](proof/microsoft-365-apps/README.md) |
| Windows 11, with Windows PowerShell and PowerShell 7 | 24 December 2026 | [Windows 11](proof/windows-11/README.md) |
| Settings sent to Windows 11 by Group Policy | 24 December 2026 | [Group Policy](proof/group-policy/README.md) |
| Downloading signed files in Edge, saving them in editors, putting them in Git and changing them | 24 December 2026 | [Downloads and changes](proof/downloads-and-changes/README.md) |
| GitHub Actions pipelines sending scripts to the Azure test site and downloading the signed copies, with a token and with a short-lived identity, and the line endings warning | 24 December 2026 | [Real pipelines](proof/pipeline/README.md) |
| App Control with signed and unsigned scripts and programs | 24 December 2026 | [App Control](proof/app-control/README.md), then the Windows test above |
| Azure Artifact Signing | 23 December 2026 | [Artifact Signing](proof/azure-artifact-signing/README.md) |
| Installing on Azure from nothing, Sentinel, restoring the database, the password vault and email | 23 December 2026 | [Operations](proof/operations/README.md) |
