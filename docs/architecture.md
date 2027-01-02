# Architecture

Status: Phase 0 foundations implemented: config, health endpoint, tenant store, audit chain and offline verifier. Phase 1 adds OIDC, scoped tokens, sessions, RBAC and initial escaped administration pages. Phase 2 adds key backends, custodian lifecycle APIs, CSRs and validated certificate imports. Phase 3 adds immutable signing policies, durable signing intents, digest-only CLI requests, detached CMS and verified RFC 3161 timestamps. Phase 4 adds individual approvals, expiry, atomic release-window caps and signed notification webhooks. Phase 5 adds fail-closed signed gates and claim-bound DSSE provenance. Phase 6 adds a digest-only client PKCS#11 module and GitHub OIDC action. Phase 7 adds an operator-only private CA command with separate HSM/DB custody and a durable day-scoped issuance/revocation ledger. Phase 8 adds shared credential budgets, HSM-signed audit checkpoints, parser fuzzing, restore drills and lab-signed release artifacts. Phase 9 adds a lab-only, loopback HTTPS CSC mock backend with scoped credential references and verified digest signatures. The opt-in script portal adds uploads, an isolated sandbox and an Azure Key Vault HSM backend ([decision 0004](decisions/0004-script-intake.md)). Azure Artifact Signing ([0005](decisions/0005-artifact-signing.md)), Office macros ([0006](decisions/0006-office-macros.md)), and programs and installers ([0007](decisions/0007-programs.md)) followed, each of them optional.

## Components

```
            humans (browser)                     CI jobs / dev machines
                 | OIDC                                | OIDC workload token or API token
                 v                                     v
        +--------------------------------------------------------+
        |                    brigalow-server                     |
        |  axum HTTP API  |  admin UI (askama + htmx, no Node)   |
        |  authn / authz  |  policy engine  |  approvals         |
        |  release windows|  gate runner    |  audit chain       |
        |  script portal  |  email          |  threat lists, SIEM|
        +-----------+----------------------+---------------------+
                    |                      |
             sqlx (Postgres)        KeyBackend trait
                    |              /       |        \
               Postgres      PKCS#11    lab-soft    Azure Key Vault,
                             (HSM /     (dev only)  Azure Artifact Signing,
                             SoftHSM2)              remote CA API (CSC mock only)

   Also reached from the server, if the operator turns them on: RFC 3161 TSA, sandbox, gates, SIEMs,
   Microsoft Graph for email, TAXII threat feeds

   brig CLI: hashes locally, submits digest, waits for approval, writes signature / CMS / timestamp
```

## Crates (Cargo workspace)

| Crate | Role |
| --- | --- |
| `brigalow-core` | Domain types, policy evaluation, approval state machine, audit chain, portal verdicts, and the rules that look for risks in macros, programs and installers. Pure, no I/O. Most unit tests live here. |
| `brigalow-crypto` | `KeyBackend` trait, with PKCS#11 (`cryptoki`), Azure Key Vault, Azure Artifact Signing and lab software backends. CSR and chain validation, CMS building, RFC 3161 client. Reads and signs scripts, Office files, programs and installers. Uses RustCrypto / `x509-cert` / `cms` crates; no hand-rolled primitives. |
| `brigalow-store` | Postgres persistence with `sqlx` migrations. Every tenant-owned table carries `org_id`; queries go through a tenant-scoped handle. |
| `brigalow-server` | axum app, OIDC, RBAC, UI templates, the script portal and its sandbox client, webhook gates, email, threat lists and SIEM feeds. Also holds the operator tools: `brigalow-admin`, `brigalow-audit` and `brigalow-ca`. |
| `brig` | CLI client. Signs by digest, and verifies exported audit logs. |
| `brigalow-pkcs11` | Client C ABI exposing one policy-bound RSA signing reference to native tools; no private material. |
| `brigalow-postgres` | Small facade over the SQLx crates, without the parts Brigalow doesn't use. |

The server coordinates database transactions and backend calls. The store persists each authorised signing intent before the worker dispatches it.

## Signing request lifecycle

```
submitted -> authorised -> (awaiting_approval) -> (gating) -> signing -> signed
     \             \                 \                \            \
      rejected      rejected          denied/expired   gate_failed   failed
```

1. **Submit**: client sends `{project, policy, digest_alg, digest, artifact_name, metadata}` plus its credential. The digest is the only artifact data that leaves the build. The script portal is the exception: it takes the whole file and works out the digest itself (see below).
2. **Authorise**: credential verified (OIDC signature, issuer, audience, expiry). Submitter rules matched against verified claims. Policy purpose and key binding checked. Release window and signature cap checked for offline keys.
3. **Approve** (if policy needs it): approvers notified; any deny rejects; k approvals advance; expiry rejects. Requester and key custodians are excluded.
4. **Gate** (if configured): each gate gets a signed webhook with the request summary and must answer pass/fail before its timeout. Timeout or error fails closed.
5. **Sign**: backend signs the digest with the bound key. The server never sees a private key.
6. **Timestamp** (optional): the server obtains an RFC 3161 token over the signature from the first configured TSA that gives a good answer. There can be up to four, each with its own pinned signer and roots. The audit entry names the one that was used, and any that sent a wrong answer.
7. **Record**: every transition appends to the audit chain inside the same database transaction as the state change.

## Script portal

```
upload -> scanning -> blocked | failed
                   \-> submitted -> (the signing request lifecycle above)
```

The portal takes PowerShell scripts and, if a project turns them on, Office files with macros (`macros = true`), and programs and installers (`programs = true`). Each project names an automatic policy and a review policy. Office files and programs can have another review policy each (`macro_policy`, `program_policy`). Which one applies is decided when the checks finish, and the request keeps a copy of it, so a later change of the settings doesn't touch files that already wait. The kind goes by the file's name, and a file whose content isn't of that kind is refused before anything is stored.

`brigalow-server` stores the upload, asks the sandbox for evidence and applies the verdict rules in `brigalow-core`. If they allow signing, it computes the digest Windows or Office expects for that kind of file and submits an ordinary signing request with the same ID, so approvals, gates, key checks and audit all still apply. The signed file is rebuilt from the stored bytes and signature at download, and both are verified again.

The sandbox is a separate image (`deploy/sandbox`) with no access to Brigalow, its database or its keys. It scans every file for malware, but reads and runs only scripts. The server reads the rest itself:

- Office files: `brigalow-crypto`'s `office` module reads the macro project, writes a new one from the source and signs that. `brigalow-core`'s `macros` module looks for risks in the code. Both only ever read. The review policy always applies, even if nothing is found. See [ADR 0006](decisions/0006-office-macros.md).
- Programs and installers: `brigalow-crypto`'s `program` module reads what they say about themselves, works out Windows' hash and adds the signature. `brigalow-core`'s `programs` module looks for risks. What was read is saved in `script_readings`. The review policy always applies. See [ADR 0007](decisions/0007-programs.md).

Three files are checked at a time, or six on Azure, unless you change it. A program or installer takes every slot, because checking one holds a few copies of it in memory. If Brigalow restarts while it's checking a file, the check starts again. A file whose checks are cut off three times is marked as failed, and never signed. One that's only waiting keeps its place.

Once a minute, the server erases files past the period an administrator has chosen, if there is one. The record and the audit log stay. The database checks the rule again, so the server can't erase a file early ([decision 0008](decisions/0008-retention.md)).

Once an hour, it lists the signed files that their owners have to say something about, if the organisation has them asked. It never stops one because nobody answered ([decision 0022](decisions/0022-owners.md)).

## Certificates the service replaces

Most keys have one certificate that a custodian imports. Azure Artifact Signing issues a new one about once a day, so for those keys Brigalow stores the profile's permanent EKU and the root it must chain to. Each signature arrives with its own certificate. Brigalow checks the signature, the chain and the EKU, then stores that certificate with the request. Code that expects a fixed public key gets an error for these keys. See [decision 0005](decisions/0005-artifact-signing.md).

## Audit chain

- Each entry: `seq`, `org_id`, `at`, `actor`, `action`, `subject`, `details` (JSON), `prev_hash`, `entry_hash = SHA-256(canonical(entry without entry_hash))`.
- Encoding v1 uses RFC 8785 canonical JSON, lowercase hex SHA-256, Unix milliseconds, sequence numbers starting at 1 and an all-zero genesis hash. Each export contains one organisation. JSON numbers must be integers within ±(2^53−1); use strings for larger values.
- Chain verification detects altered entries, reordering and interior deletion. Without an independently retained head or signed checkpoint it cannot detect suffix truncation or a fully rewritten chain.
- The operator runs `brigalow-audit checkpoint` to sign the tenant and exact chain head with a dedicated HSM audit key. Keep the checkpoint outside the signing host.
- `brig audit verify <export.jsonl>` recomputes the chain offline. Supply `--checkpoint` and an independently pinned `--public-key` to verify its signed head.
- The table is insert-only for the app's database role (no UPDATE or DELETE grants).

## Identity and tenancy

- Humans: OIDC authorisation code + PKCE with any standards-compliant IdP. Group claims can map to roles.
- Names: at each sign-in Brigalow stores the name and login the identity provider sent, in `brigalow.people`, and shows them beside uploads, requests and decisions. They are display only. Roles, approval exclusions and audit entries use the actor, which is the issuer and subject. The name stays after someone leaves, so old records remain readable; an operator can delete the row.
- Access: roles come from identity provider groups, plus any an administrator gives on the Users page (`brigalow.access`). An administrator can also limit which types of file each person may upload. Someone who signs in with no role is remembered but gets no session. Nobody can change their own access, and custodian roles come only from groups.
- Reviewers: a policy can name people, one or more directory groups (`group:["<issuer>","<id>"]`, because two sign-in services can have a group with the same name), or `role:approver` for anyone with the Approver role when they decide. `brigalow.people.groups` has the groups somebody was in at their last sign-in, in the same form, but only ones that a policy or a proposal names. It's empty for somebody who's blocked. It's read for every request and again before signing.
- Event feeds: a background task per SIEM reads the audit log in order and remembers the last entry each one accepted (`brigalow.event_feeds`). See [the SIEM guide](guides/siem.md).
- Email: a background task looks every 20 seconds for things people need to know, and queues each one in `brigalow.outbox` under a unique reason, so a restart never repeats one. Another step sends what's due through Microsoft Graph, one message for each person. What an email says is worked out as it's sent, so anything already dealt with is left out. See [the email guide](guides/email.md). If the mailbox is in another tenant, the managed identity's token is first exchanged for one there, through an app that trusts it.
- Webhooks: a message is saved in `brigalow.webhook_outbox` in the background, and one task for each organisation sends them one at a time. What doesn't arrive goes again with the same `event_id` and a new time and signature, for a day. At most 5,000 wait. The row goes, and the audit entry comes, in one transaction. See [the webhooks guide](guides/webhooks.md).
- Threat lists: a background task fetches each TAXII 2.1 feed when it's due and stores its entries in `brigalow.indicators`. `brigalow-core` finds the domains, addresses and links in a script or macro, and the web addresses in a program or installer, and says what a match means. What each file mentions is kept in `brigalow.script_observables`, so signed files are compared again when a feed changes. See [the threat list guide](guides/threat-lists.md).
- Someone who approved a request can reject it while it's waiting. That's a row in `brigalow.changed_minds`, so the approval is never rewritten.
- Decisions: who, when and why are in `brigalow.approval_decisions`, separate from the signing record because existing `brig` clients reject records with fields they don't know. Upgrading fills in who and when for earlier decisions from the audit log. They show "No reason was recorded".
- The site root leads to sign-in when one organisation is configured. With several, it names none of them.
- A signed-out browser that opens a page goes straight to the sign-in service when there is only one, then back to that page. With several services, people choose first.
- Humans on the command line (off by default): an access token that an approved client, such as the Azure CLI, obtained for Brigalow is exchanged for an ordinary session with the same roles. Both routes must identify people by the same stable claim.
- Workloads: OIDC ID tokens from CI (GitHub Actions first). Trust is configured per org as `{issuer, audience}` plus claim rules per submitter.
- Where a file came from: each upload keeps the checked claims of the build that sent it. `brigalow-core`'s `build` module is the only thing that turns them into the repository, commit and run that people see, in one way for every build system. It gives nothing for a person or an API token.
- API tokens: for systems without OIDC. Hashed at rest, scoped to one project and one policy, mandatory expiry.
- Tenancy: `org_id` on every tenant table, enforced in the store layer and tested by cross-tenant access tests on every endpoint.
- Routes: `brigalow-server/src/routes.rs` has every address, with a rule for what it may show: nothing about files, one thing by its ID, a list or a count, or closed to people who only have roles in projects. Uploads and folders keep their part of the list beside their handlers. To add an address, add a line with its rule. The tests then ask for it, and say what else they need to know (AT-TEN-02).
- Projects: somebody can have roles in single projects. Each transaction says how far it reaches, and a rule on every table with files in it leaves out the rest. What's only right when nothing is left out, such as whether a file was stopped, is asked for the whole organisation, with a reason ([decision 0023](decisions/0023-teams.md)).

## Configuration and secrets

- Config file plus environment variables. No secrets in the config file: HSM PINs and DB passwords come from env or a file path with `0600` permissions.
- On Azure, every secret is in one Key Vault that only Brigalow's network can reach. Container Apps resolves the database and registry passwords from it; Brigalow reads threat feed passwords from it itself, on each refresh. Database set-up jobs have their own identity, so the running service can't read the owner password. Audit export to Sentinel uses the managed identity through a data collection endpoint and rule.
- Modes: `lab` (software keys allowed, banner shown everywhere, refuses `release` purpose) and `production` (software backend refuses to load).

## Deliberate non-features

- No private key export endpoint, even for admins.
- No "approve all" bulk action. [Sending a folder](decisions/0009-folders.md) groups files on a page, but each one is still decided by itself.
- No silent fallback from HSM to software keys.

## Production reference and dependency boundaries

The production reference supports one HTTP process behind a TLS proxy. Pending browser OIDC state remains process-local; existing sessions, approvals and signing intents are durable. Helm rejects replicas greater than one. The image runs non-root with a read-only filesystem and requires an operator-provided PKCS#11 module. The [Azure templates](../deploy/azure/README.md) run the same image with Key Vault instead. SoftHSM exists only in the acceptance target. See [operations](operations.md).

`brigalow-admin` applies embedded SQLx migrations and creates organisations using separate owner credentials. The HTTP runtime checks exact schema versions/checksums with read-only migration-history access. `brigalow-postgres` is a small re-export facade over official SQLx core/Postgres crates, excluding unused SQLite dependencies; no database protocol or crypto is implemented there. The authorization URL and S256 PKCE challenge are built with `url`, `sha2` and `base64` (no OAuth client crate); jsonwebtoken/AWS-LC verifies RS256 tokens with explicit OIDC claim checks. [ADR 0003](decisions/0003-dependency-audit.md) records dependency choices and audit gates.
