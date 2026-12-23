# Introduction

## Purpose

This document describes how Brigalow's script portal is designed: what it has to do, how it's built, what it depends on, and what's still open. It's for people deciding whether to use it, and for people who'll look after it.

## What's covered

| Covered here | Covered elsewhere |
|---|---|
| The script portal on Azure | Installing it: *Azure Deployment Guide* |
| Signing keys, policies and approvals | Threats and tests in detail: *Security* |
| Records, integrations and identity | Daily use: *User Guide* and *Administrator Guide* |
| Limits, risks and decisions | Procedures: *Standard Operating Procedures* |

The portal can also check and sign the macros in Word, Excel and PowerPoint files. That's off unless you turn it on, and sections 5 and 6 cover it.

Brigalow can sign other kinds of files by their fingerprint, from build pipelines and signing tools. Section 6 covers that briefly.

# What it has to do

## The problem

PowerShell scripts run much of a Windows organisation, and attackers use them too. Windows can be told to run only signed scripts, but that raises three questions: who signs them, how do they know what they're signing, and where does the key live? In many places the answers are "whoever has the certificate", "they don't" and "on someone's laptop".

## What it must do

| ID | Requirement | Section |
|---|---|---|
| F1 | People upload PowerShell scripts in a browser, or from a pipeline | 5 |
| F2 | Every script is scanned for malware, read by rules, and run in isolation before a decision | 5 |
| F3 | Harmless scripts are signed without waiting for a person | 5 |
| F4 | Risky scripts need approval from someone other than the author | 5, 6 |
| F5 | Dangerous scripts can't be signed by anyone | 5 |
| F6 | A rejection says who, when and why | 5 |
| F7 | Signatures are standard and work on Windows without extra software | 6 |
| F8 | Administrators manage people and roles, and what they can upload | 9 |
| F9 | Every action is recorded, searchable and exportable | 10 |
| F10 | The audit log can go to a SIEM | 8, 10 |
| F11 | People are emailed when something needs them, and reminded | 8, 11 |
| F12 | Scripts are compared with threat lists, and again after signing | 5, 8 |
| F13 | If it's turned on, macros in Office files are checked, read by a person and signed | 5, 6 |

## How well it must do it

| ID | Requirement | How it's met |
|---|---|---|
| N1 | Signing keys can't be copied | HSM keys marked non-exportable |
| N2 | Data stays in Australia | Templates accept only Australian regions. Section 14 lists the exceptions |
| N3 | A failure never causes a signature | Every check has to finish and match |
| N4 | Changes to the audit log can be detected | Chained entries, an offline checker and a SIEM copy |
| N5 | Scripts up to 20 MB | Tested to nearly 20 MB in the sandbox, and 3 MB end to end on Azure |
| N6 | Usable without training | Plain wording, built-in guides, and every result says what to do next |
| N7 | Works on phones and with keyboards | We measure every page at four widths and check text contrast by hand before a release |

# The solution at a glance

![Brigalow and what it connects to](diagrams/context.png)

1. A person signs in with their work account and uploads a script.
2. Brigalow starts a sealed container that scans the script, reads it and runs it, then reports what it saw.
3. Brigalow's rules turn that report into one of three results: sign, review or block.
4. If it needs review, an approver decides.
5. Brigalow sends the script's fingerprint to the HSM, gets back a signature and adds it to a copy of the script.
6. The person downloads the signed copy. Windows checks it whenever it runs, without contacting Brigalow.

## Main ideas

**The sandbox reports, and Brigalow decides.** Scanning and rating finish before the script runs. Brigalow then turns the ratings into a result, and refuses a report that doesn't match the script.

**Automatic signing is an allowlist.** A script is signed without a person only when every command is known to read, calculate or print. Anything Brigalow doesn't recognise goes to a reviewer.

**The key only signs what came through the portal.** A key set up for scripts refuses any other request, so there's no side door.

**What's signed is what was read.** An Office file can hold a second, compiled copy of its macros. Brigalow removes it and signs the code the reviewer saw, along with any forms.

**Rules can't be edited, only replaced.** Each signature records the policy that allowed it, so that record stays true.

# Architecture

![Inside Brigalow](diagrams/components.png)

| Part | What it does |
|---|---|
| **brigalow-server** | The website and API. Handles sign-in, uploads, scanning, signing and SIEM feeds |
| **brigalow-core** | The rules: verdicts, risks in macros, approvals, roles, policies and the audit chain. It has no network or disk access, which makes it easier to test and review |
| **brigalow-store** | All database access. Every query is limited to one organisation |
| **brigalow-crypto** | Talks to HSMs, builds and checks signatures, certificates and timestamps. Reads and signs Office files |
| **brig** | Command-line tool for signing files and checking audit logs |
| **brigalow-pkcs11** | Lets existing signing tools use Brigalow |
| **Operator tools** | `brigalow-admin` for the database, `brigalow-audit` for signed checkpoints, `brigalow-ca` for an optional private certificate authority |
| **Sandbox** | A separate image with PowerShell 7, ClamAV and the code rules. It knows nothing about Brigalow |

## Technology

| Choice | Why |
|---|---|
| Rust | Memory safety in a program that handles hostile input |
| Pages made on the server, with htmx | No JavaScript build system and very little code in the browser |
| PostgreSQL | Transactions, so an action and its audit entry are saved together. Row-level security keeps organisations apart |
| Published cryptography libraries (RustCrypto) | Reviewed by others. Nothing home-made |
| Azure Key Vault Premium | HSM keys in Australia, without running hardware |
| Azure Container Instances | A new, isolated container for each script |

# The script portal

## From upload to download

![Every state a script can be in](diagrams/states.png)

| State | On the page | Moves on when |
|---|---|---|
| `scanning` | Checking | The sandbox reports, or fails |
| `blocked` | Blocked | Never |
| `awaiting_approval` | Needs review | Enough people approve, one rejects, or time runs out |
| `signing` | Signing | The HSM and timestamp service answer |
| `signed` | Signed | Never |
| `rejected` | Rejected | Never |
| `expired` | Not reviewed | Never |
| `failed` | Couldn't finish | Never. The person uploads it again |

## Limits

| Limit | Value |
|---|---|
| File types | `.ps1`, `.psm1`, `.psd1`, and Office files with macros if they're turned on. Administrators can limit these for each person |
| File size | 20 MB |
| Upload size and count | 100 MB and 20 files |
| Scripts being checked at once, for each person | 50 |
| Scans at the same time | 3 |
| Time to start a sandbox | 10 minutes at most |
| Time a script may run | 45 seconds |
| Findings kept | 200, most serious first |
| Source shown on one page | 5,000 lines |
| Inside an Office file | 5,000 parts and 200 MB once unpacked, 20 MB of macro project and 10 MB of code |

## The checks

![How a script is checked](diagrams/scan.png)

| Check | How | What it reports |
|---|---|---|
| Malware | ClamAV, with its list of known malware built into the image | The name of any match, and whether the scan finished |
| Code | PowerShell's own parser, then about 30 rules | Findings, each with a line number |
| Threat lists | Finds every domain, address and link, including simply hidden ones, and compares them and the file with your feeds | Whether anything matched, what was compared, and with which lists. For an Office file, it compares only addresses in the macros and forms |
| MITRE ATT&CK | Links each finding to the techniques it's related to | Technique numbers. They never change the result |
| Behaviour | Runs it as an ordinary user with no network, and records system calls | Programs started, files written or deleted, connections tried, and commands the sandbox doesn't have |

Data files (`.psd1`) are parsed and scanned but not run.

## Office files with macros

This is off unless you set `macros = true` for a project. Then the portal also accepts `.docm`, `.dotm`, `.xlsm`, `.xltm`, `.xlam`, `.pptm`, `.potm` and `.ppam`. They use the same page, malware scan, threat lists, approvals and audit log as scripts. This is what differs:

| Step | What happens |
|---|---|
| **Read** | Brigalow reads the file itself and strictly. If any part could be understood in two ways, it refuses the file, because Office might understand it differently |
| **Refuse** | Older formats, files with a password, Excel 4.0 macro sheets, documents already signed as a whole, and files with no macros. The page says what to do about each |
| **Scan** | ClamAV scans the file in a new container. It isn't opened or run there, because the sandbox is Linux and has no Office |
| **Look for risks** | Almost 30 rules look at the code and the file: macros that run by themselves, start programs, use the internet or hide text, hidden modules, and links to other files |
| **Review** | A person decides unless the checks block the file, even if nothing was found. They see all the code, with the line numbers Office's editor shows, and the plain English text Brigalow finds in forms. Pictures and other data in a form are signed but not shown |

A reviewer who downloads the code gets a text file, never the Office file, so nothing they open can run.

## The verdict

| Evidence | Result |
|---|---|
| Malware, a match with a threat list, or any other high finding | **Block** |
| Any medium finding, any recorded behaviour, a run that didn't finish, or a command the sandbox doesn't have | **Review** |
| An Office file with macros and no high finding | **Review**, always |
| Only low findings, or none | **Sign** |
| The report is missing, late, too large, or doesn't match this script | **Fail.** Nothing is signed |

The report must carry the random number Brigalow made for this scan and the script's exact fingerprint. An old or swapped report is refused.

## After a script is signed

![How threat lists are used](diagrams/threat-flow.png)

Brigalow keeps a note of what each script mentions. When a threat list changes, it compares signed scripts again. A match stops downloads, adds an audit entry and emails administrators. It can't reach copies that are already on computers.

## Rejections and other explanations

Every finished script shows a panel that says what happened, why, who decided, when, and what to do next. A rejection can't be saved without a reason of up to 1,000 characters. Decisions are stored in a table that can only be added to.

# Signing

## How a script is signed

![How a signature is made](diagrams/sign-make.png)

1. Brigalow reads the script in the encoding it was saved in, and works out Microsoft's standard fingerprint for PowerShell.
2. It creates a signing request that names the policy, key and requester. The decision and its audit entry are saved together before the HSM is contacted.
3. The HSM signs, and Brigalow checks the answer against the public key.
4. If the policy asks for a timestamp, Brigalow gets one and checks it. If it can't, the request fails.
5. When someone downloads the script, Brigalow rebuilds the signed copy from the stored script and signature, and checks both again.

If the connection drops after the HSM was asked, Brigalow doesn't try again by itself. It marks the request as failed, and nobody gets a signature. The vault may still have made one, so its log can show a signature that Brigalow doesn't have.

## How an Office file is signed

![What happens to each part of an Office file](diagrams/macro-parts.png)

1. Brigalow reads the macro project and writes a new one from what it read: the code, the project's settings, and any forms. The compiled copy and any older signature are left out.
2. It works out the fingerprint of the new project the way Microsoft's specification describes, with the differences we found in files Office signed.
3. The HSM signs it, with the same key, policies and timestamp service as scripts.
4. Brigalow puts the project and its signature back in the document. Everything else in the file keeps its content.

It makes only Microsoft's newest macro signature, called V3. The older two are weaker: they're based on MD5, or leave out parts of the project. Office needs an update from about March 2021 or later to accept V3.

::: good
**Tested in Excel, Word and PowerPoint 2024 on 24 December 2026.** Office ran signed files of all eight types and refused unsigned or altered ones. When we added a different compiled copy after signing, Office ignored it and ran the signed code. The results are in `docs/proof/office-macros`. We haven't tested Microsoft 365 Apps or older versions, so use SOP 19 to test yours.
:::

## Keys

![The life of a signing key](diagrams/key-life.png)

| Where keys can live | Used for | Status |
|---|---|---|
| Azure Key Vault Premium | The script portal on Azure | Tested on Azure |
| Azure Artifact Signing | Optional. Certificates managed by Microsoft | Tested on Azure |
| Your own HSM, through PKCS#11 | Running Brigalow yourself | Tested with SoftHSM2, not with vendor hardware |
| Software keys | Development only. Production mode refuses them | Tested |

Each key has one purpose: scripts, releases, tests or provenance. A key can't be used for another.

## Policies and approvals

| Rule | Detail |
|---|---|
| Who may approve | Named people, or anyone with the Approver role |
| How many | Up to 32. One rejection ends it |
| How long | Up to 7 days |
| Who can't | The requester, and key custodians |

## Signing other files

Build systems can send a file's fingerprint instead of the file, using the `brig` tool, a GitHub Action or the PKCS#11 module. Brigalow checks who's asking and whether policy allows it, then signs. **It doesn't see or scan the file.** These requests use separate keys, so they can't produce the signature scripts get.

# Information it keeps

![The main records and how they connect](diagrams/data-model.png)

| Table | Holds | Can it change? |
|---|---|---|
| `organisations`, `projects` | Names and IDs | Add only |
| `signing_keys` | Public key, certificates, state and purpose | State moves forward |
| `policies` | Signing rules | Never edited |
| `script_intakes` | The script or Office file, its fingerprint, scan report, verdict and ticket number | State moves forward |
| `sign_requests` | Who asked, under which policy, and the signature | State moves forward |
| `approval_decisions` | Who, when, yes or no, and why | Add only |
| `access` | Roles and file types given in Brigalow, and blocks | Yes, by administrators |
| `people` | Names and sign-ins, to show on pages | Updated at sign-in |
| `credentials` | Hashes of sessions and API tokens | Can be revoked |
| `audit_entries` | Everything that happened | Add only |
| `event_feeds` | The last entry each SIEM accepted | Yes, by the feed |
| `outbox`, `mail_status` | Emails waiting to go, and whether sending works | Yes, by the scheduler |
| `threat_feeds`, `indicators`, `techniques` | Each list, and how far it has got | Yes, as each list says |
| `script_observables` | What each script mentions | Add only |
| `late_matches` | Signed scripts that were listed later | Add only |
| `rate_limits` | Recent request counts | Yes, and old ones are cleared |

**Keeping organisations apart.** Every table that holds an organisation's data records which one it belongs to. The database itself enforces that, so a mistake in the code can't show one organisation another's data.

**Personal information.** Names, sign-in names, what people did and when. Scripts may contain more, and Office files can contain anything that was in the document. Nothing is deleted automatically yet, so agree on how long to keep it.

# What it connects to

| Connects to | Why | How it signs in | What's sent | If it's down |
|---|---|---|---|---|
| Microsoft Entra ID | Sign-in | OpenID Connect with PKCE | Nothing about scripts | Nobody new can sign in |
| Azure Key Vault | Signing, and its own passwords | Managed identity, over a private connection | A fingerprint | Nothing can be signed, and the site may be unavailable |
| Azure Container Instances | Sandboxes | Managed identity | The script or Office file, inside your network | Scripts can't be checked |
| Azure Monitor, through a data collection endpoint and rule | Sentinel | Managed identity | Audit entries | Brigalow keeps its place and catches up |
| Splunk, HTTPS, syslog | Other SIEMs | A token, or TLS | Audit entries | The same |
| Microsoft Graph (optional) | Email | Managed identity. For a mailbox in another tenant, an app that trusts it | Names, script names, reasons and links | Emails wait, and are sent later if they still matter |
| TAXII 2.1 feeds (optional) | Threat lists | A password or token, kept in Key Vault | Nothing about scripts | The last copy is used, and each script says so |
| Timestamp service | Proof of when | None | A fingerprint of the signature | Scripts that need one can't be signed |
| Azure Artifact Signing (optional) | Another way to sign | Managed identity | A fingerprint | Requests that use it fail |
| Your own checks, called gates (optional) | Extra rules before signing | A shared secret | IDs, the requester's verified details and the fingerprint | The request is refused |

## The API

| Request | Does |
|---|---|
| `POST /v1/orgs/{org}/projects/{project}/scripts` | Uploads a script or Office file |
| `GET /v1/orgs/{org}/scripts/{id}` | Gets its status |
| `GET /v1/orgs/{org}/scripts/{id}/signed` | Downloads the signed copy |
| `POST /v1/orgs/{org}/projects/{project}/policies` | Creates a policy |
| `POST /v1/orgs/{org}/projects/{project}/keys` | Registers a key |
| `POST /v1/orgs/{org}/keys/{key}/csr`, `/certificate`, `/activate`, `/disable`, `/retire` | Moves a key through its life |
| `POST /v1/orgs/{org}/tokens` | Creates an API token |
| `GET /healthz`, `GET /livez` | Shows whether it's healthy |

# Who can do what

![Signing in](diagrams/signin.png)

Entra ID says who someone is and which groups they're in. Brigalow turns groups into roles, adds any roles an administrator has given, and removes everything if the person is blocked.

| Role | Can | Can't |
|---|---|---|
| Submitter | Upload, and see their own scripts | See other people's, or approve |
| Approver | See every script, and decide on other people's | Decide on their own |
| Auditor | See everything, including the audit log | Change anything |
| Project administrator | See scripts, and create projects and policies | Manage people |
| Administrator | Manage people and projects, and read the audit log | Change their own access, or manage keys |
| Key custodian | Manage keys | Upload or approve, ever |

Pipelines use a short-lived identity from the build system, or an API token limited to one project and one policy. They can upload, and risky scripts still wait for a person. They can never approve.

# The audit log

![The audit log and its copies](diagrams/audit-chain.png)

| Part of an entry | Meaning |
|---|---|
| `seq` | Its number, starting at 1 with no gaps |
| `at` | When, in UTC |
| `actor` | Who, by permanent ID |
| `action` | What they did, such as `script.uploaded` |
| `subject` | What they did it to |
| `details` | More about it, never including a script's contents |
| `prev_hash`, `entry_hash` | The link to the entry before, and this entry's own fingerprint |

**What the chain proves.** Changing, moving or removing an entry breaks every link after it. Anyone can check that with `brig audit verify`, without trusting the server.

**What it doesn't prove.** Someone with full control of the database could remove the newest entries, or rebuild the whole chain. A second copy shows that: your SIEM's, or a signed checkpoint. Checkpoints need an HSM connected through PKCS#11, so on Azure Key Vault, use the SIEM.

# Things it does by itself

Brigalow has its own scheduler, so it doesn't need another service to remind people or update lists. What it has to do is kept in the database, so a restart loses nothing and repeats nothing.

![How a reviewer hears about a script](diagrams/mail-flow.png)

| Job | How often |
|---|---|
| Look for emails to send, reminders that are due and warnings for administrators | Every 20 seconds |
| Send audit entries to each SIEM | Every 5 seconds |
| Look for threat lists that are due an update | Every 30 seconds. Each list is fetched every hour unless you change it |
| Compare signed scripts with threat lists again | Every 30 seconds |
| Close requests nobody decided, and scans that were interrupted | Every second |

Each email has a unique reason, such as "this reviewer, this script, 24-hour reminder", and a reason is only ever used once. New items wait 45 seconds, so several uploads together make one email.

# Running on Azure

![What the templates create in Azure](diagrams/azure.png)

The *Azure Deployment Guide* has the network, permissions and sizes in detail. The main points:

- Everything is in one Australian region.
- The database and sandboxes have no public address, and Key Vault refuses everyone outside Brigalow's network.
- The website accepts connections only from networks you list.
- Brigalow signs in to Azure with a managed identity, so there's no password to leak. The few passwords it can't avoid, such as the database's, are in Key Vault.
- One copy runs at a time.

![A production design to aim for](diagrams/azure-production.png)

The second picture is what we recommend for production. We haven't built it, and the templates don't create all of it yet.

# Running it day to day

| If this fails | What happens | Is anything signed wrongly? |
|---|---|---|
| Brigalow restarts during a scan | The script says it couldn't finish. The person uploads it again | No |
| Brigalow restarts while something waits for approval | Nothing is lost | No |
| The connection drops while the HSM is signing | The script couldn't finish, and it isn't tried again | No. The vault's log may show an extra signature |
| The sandbox can't start | The script couldn't finish | No |
| The database stops | The site is down | No |
| The SIEM stops | Entries wait and catch up later | No |

**Speed.** On Azure, small scripts usually finished in one to two minutes, most of which is starting the container.

**One copy only.** Sign-ins that are partway through are kept in memory, so two copies would confuse them. An upgrade interrupts anyone who is signing in at that moment.

**Health.** `/livez` says the program is running. `/healthz` also checks the database and the signing key.

# Where information is kept

| Information | Where | Leaves Australia? |
|---|---|---|
| Scripts, decisions, audit log, names | Database in your region | No |
| Backups | The same region | No |
| Signing key and passwords | Key Vault in your region | No |
| Audit entries for Sentinel | Log Analytics in your region | No |
| Audit entries for another SIEM | Wherever it's hosted. They include names, script names and reviewers' reasons | That depends on your SIEM |
| Sign-in | Microsoft Entra ID | That depends on your Microsoft tenant, not Brigalow |
| Emails | Your Microsoft 365 tenant | That depends on your Microsoft tenant |
| Fingerprint for a timestamp | The timestamp service you choose | Possibly |
| Fingerprint for Artifact Signing | Japan East, if you turn it on | Yes |

A fingerprint can't be turned back into a script.

# Assumptions, limits and risks

## Assumptions

- Staff have accounts in Microsoft Entra ID, protected with multi-factor authentication.
- You have a certificate authority, and can put its certificates on your computers.
- Windows is set up to enforce signing. Brigalow can't do that part.

## Known limits

| Limit | Effect | What to do for now |
|---|---|---|
| One copy at a time | A short interruption for upgrades | Upgrade outside busy hours |
| The sandbox is Linux | Windows-only commands can't be tried, so they go to a reviewer | Expect more reviews for administration scripts |
| Nothing is deleted automatically | Uploads build up | Agree a period with your records team |
| Signed checkpoints need PKCS#11 | Not available with Key Vault | Connect a SIEM |
| Malware signatures refresh only when the image is rebuilt | They can go out of date | SOP 12 |
| Changing the signing certificate on Azure needs a pause | Nobody can sign during it | SOP 8 |
| No page for keys or policies | Custodians and administrators use commands | Follow the procedures |
| Signed macros are tested only in Office 2024 | Another version may behave differently | Test with your own version first (SOP 19) |
| Macros can't be run in the sandbox | A person has to read every one | Allow time for reviews, and choose reviewers who read VBA |
| A macro signature doesn't cover cells, text or pictures | Code that takes a command from a cell can be redirected | Reviewers are told to look for it |

## Risks

| Risk | Likelihood | Harm | Response |
|---|---|---|---|
| Reviewers approve without reading | Medium | High | Choose people who read PowerShell, and VBA if you sign macros, and check a sample of approvals each quarter |
| Someone with Azure Owner changes what's running | Low | High | Make that access temporary, and alert on changes |
| A malicious script passes every check | Low | High | App Control, endpoint protection and a quick response (SOP 4) |
| The certificate expires without a plan | Medium | Medium | Timestamps, and a reminder two months ahead |
| Nobody outside the project has tested its security | Certain | Unknown | Commission an independent test before you rely on it |

The likelihoods are our judgement. Replace them with your own.

## Decisions made

| Decision | Why | Recorded in |
|---|---|---|
| Accept whole scripts, as an option you turn on | Checking a script needs its contents | `docs/decisions/0004` |
| Automatic signing uses an allowlist | A quiet run on Linux proves little about Windows | `docs/decisions/0004` |
| Blocks can't be overridden | An override would become the normal way through | `docs/decisions/0004` |
| Azure Artifact Signing is optional | It has no Australian region, and its certificate changes daily | `docs/decisions/0005` |
| A person approves every macro, and compiled code is removed | Brigalow can't run macros, and the compiled copy can differ from what was read | `docs/decisions/0006` |
| Key custodian comes only from the identity provider | Running the site should never lead to the keys | `docs/threat-model.md` |

# Requirements and their tests

| Requirement | Tests |
|---|---|
| F1 Upload | AT-SCR-02, AT-SCR-08, AT-SCR-09 |
| F2 Checks | AT-SCR-05, AT-SCR-06 |
| F3 Automatic signing | AT-SCR-02 |
| F4 Second person | AT-SCR-03, AT-APR-01, AT-APR-02 |
| F5 Blocks | AT-SCR-05, AT-SCR-08 |
| F6 Reasons | AT-SCR-07 |
| F7 Standard signatures | AT-SCR-01, and the Windows results in `docs/proof` |
| F8 People | AT-USR-01 |
| F9 Audit log | AT-LOG-01, AT-AUD-01 |
| F10 SIEM | AT-SIEM-01, and the Azure results in `docs/proof/operations` |
| F11 Email | AT-MAIL-01, against a stand-in for Microsoft Graph |
| F12 Threat lists | AT-INTEL-01, against a stand-in TAXII server |
| F13 Office macros | AT-MAC-01 to AT-MAC-04, and the Office results in `docs/proof/office-macros` |
| N1 Keys can't be copied | AT-KEY-03, with a software HSM. On Azure, Brigalow refuses to start with a key that can be exported |
| N2 Data stays in Australia | The templates refuse other regions. There's no automated test |
| N3 Fail closed | AT-SCR-05, AT-GATE-01 |
| N4 Tamper evidence | AT-AUD-01, AT-AUD-02 |
| N5 Size | AT-SCR-08 |
| N6, N7 Easy to use | AT-HELP-01 for the guides. The rest is checked by hand |

Each test is described in `docs/acceptance-tests.md` in the repository.

# Settings and words

## Main settings

| Setting | What it does |
|---|---|
| `mode` | `production` or `lab`. Production refuses software keys |
| `backend` | Where keys live: `azure_key_vault`, `pkcs11` or `software` |
| `[key_vault]` | The vault's address, and which keys belong to which project |
| `[intake.scanner]` | How sandboxes are started |
| `[[intake.bindings]]` | Which policies the portal uses, and whether it accepts Office files (`macros`) |
| `[tsa]` | The timestamp service and its certificate |
| `[[trust_anchors]]` | Root certificates that signing certificates must lead to |
| `[[siem]]` | Where to send the audit log |
| `[[email]]` | The mailbox to send from, the time zone and when to remind people |
| `[[threat_feeds]]` | Each threat list, and what to do about a match |
| `[rate_limit]` | Requests allowed for each person or token. The default is 600 a minute |
| `[support]`, `logo_file` | Your help desk and logo |

Passwords never go in the settings file. They come from the environment, or from files only Brigalow can read.

## Words

| Word | Meaning |
|---|---|
| **Authenticode** | Microsoft's standard for signing programs and scripts |
| **CMS, PKCS #7** | The standard container for a signature and its certificates |
| **HSM** | Hardware security module. It uses keys without giving them out |
| **Macro, VBA** | A small program inside an Office file, and the language it's written in |
| **Managed identity** | An Azure service's own login, with no password |
| **OpenID Connect** | The standard way to sign in through another service |
| **PKCE** | A protection against someone intercepting a sign-in |
| **PKCS#11** | The standard way for programs to talk to an HSM |
| **RFC 3161** | The standard for timestamps |
| **SIEM** | A security team's system for watching logs |
| **TAXII, STIX** | The standard ways to share threat lists, and to describe what's in them |
| **V3 signature** | Microsoft's newest kind of signature for macros |
