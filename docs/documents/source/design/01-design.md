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

The portal can also take Word, Excel and PowerPoint files with macros, and Windows programs and installers. Each is off unless you turn it on. Sections 5 and 6 cover both.

Brigalow can sign any other file by its fingerprint, from build pipelines and signing tools. Section 6 covers that briefly.

# What it has to do

## The problem

PowerShell scripts run much of a Windows organisation, and attackers use them too. Windows can be told to run only signed scripts, but that raises three questions: who signs them, how do they know what they're signing, and where does the key live? In many places the answers are "whoever has the certificate", "they don't" and "on someone's laptop". Office macros, programs and installers raise the same questions.

## What it must do

| ID | Requirement | Section |
|---|---|---|
| F1 | People upload PowerShell scripts in a browser, or from a pipeline | 5 |
| F2 | Every script is scanned for malware, read by rules, and run in isolation before a decision | 5 |
| F3 | Harmless scripts are signed without waiting for a person | 5 |
| F4 | Risky scripts need approval from someone other than whoever sent them | 5, 6 |
| F5 | Dangerous files can't be signed by anyone | 5 |
| F6 | A rejection says who, when and why | 5 |
| F7 | Signatures are standard and work on Windows without extra software | 6 |
| F8 | Administrators manage people and roles, and what they can upload | 9 |
| F9 | Uploads, decisions, signatures, downloads and changes are recorded, searchable and exportable | 10 |
| F10 | The audit log can go to a SIEM | 8, 10 |
| F11 | People are emailed when something needs them, and reminded | 8, 11 |
| F12 | Uploads are compared with threat lists, and again after signing | 5, 8 |
| F13 | If it's turned on, macros in Office files are checked, read by a person and signed | 5, 6 |
| F14 | If it's turned on, programs and installers are checked, approved by a person who's told where they came from, and signed | 5, 6 |

## How well it must do it

| ID | Requirement | How it's met |
|---|---|---|
| N1 | Signing keys can't be copied | HSM keys marked non-exportable |
| N2 | Data stays in Australia | Templates accept only Australian regions. Section 14 lists the exceptions |
| N3 | A failure never causes a signature | Every check has to finish and match |
| N4 | Changes to the audit log can be detected | Chained entries, an offline checker and a SIEM copy |
| N5 | Scripts and Office files up to 20 MB, programs and installers up to 50 MB | The sandbox is tested with scripts of nearly 20 MB and a program of nearly 50 MB. A 3 MB script has been signed on Azure |
| N6 | Usable without training | Plain wording, built-in guides, and every result says what to do next |
| N7 | Works on phones and with keyboards | Every change is checked against the WCAG 2.2 A and AA rules that a program can test, with contrast, at two widths and in light and dark colours. We check the keyboard ourselves when pages change a lot. Nobody who relies on a screen reader has tried it yet |

# The solution at a glance

![Brigalow and what it connects to](diagrams/context.png)

1. A person signs in with their work account and uploads a file.
2. Brigalow starts a sealed container that scans the file for malware. If it's a script, the container also reads it and runs it, then reports what it saw. Brigalow reads Office files, programs and installers itself.
3. Brigalow's rules turn all of that into one of three results: sign, review or block.
4. If it needs review, an approver decides. Office files, programs and installers always do, unless they're blocked.
5. Brigalow sends the file's fingerprint to the HSM, gets back a signature and adds it to a copy of the file.
6. The person downloads the signed copy. Once they're set up to, Windows and Office check it without contacting Brigalow.

## Main ideas

**The sandbox reports, and Brigalow decides.** Scanning and rating finish before the script runs. Brigalow then turns the ratings into a result, and refuses a report that doesn't match the file.

**Automatic signing is an allowlist.** A script is signed without a person only when every command is known to read, calculate or print, and it's written plainly enough to follow. Anything else goes to a reviewer.

**The key only signs what came through the portal.** A key set up for the portal refuses any other request, so there's no side door.

**What's signed is what was read.** An Office file can hold a second, compiled copy of its macros. Brigalow removes it and signs the code the reviewer saw, along with any forms.

**For a program, where it came from matters most.** Nobody can read a finished program. So the uploader has to say where it came from, a person checks that, and both are recorded. What Brigalow can read in the file helps them decide, but proves nothing.

**Rules can't be edited, only replaced.** Each signature records the policy that allowed it, so that record stays true.

# Architecture

![Inside Brigalow](diagrams/components.png)

| Part | What it does |
|---|---|
| **brigalow-server** | The website and API. Handles sign-in, uploads, scanning, signing, email, threat lists and SIEM feeds |
| **brigalow-core** | The rules: verdicts, risks in macros and programs, approvals, roles, policies and the audit chain. It has no network or disk access, which makes it easier to test and review |
| **brigalow-store** | All database access. Every query is limited to one organisation |
| **brigalow-crypto** | Talks to HSMs, builds and checks signatures, certificates and timestamps. Reads and signs scripts, Office files, programs and installers |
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
| Azure Container Instances | A new, isolated container for each upload |

# The script portal

## From upload to download

![Every state an upload can be in](diagrams/states.png)

The picture shows scripts. An Office file, program or installer never goes straight from **Checking** to **Signing**.

| State | On the page | Moves on when |
|---|---|---|
| `scanning` | Checking | The sandbox reports, or fails |
| `blocked` | Blocked | Never |
| `awaiting_approval` | Needs review | Enough people approve, one rejects, its author withdraws it, or time runs out |
| `signing` | Signing | The HSM and timestamp service answer. If one is away, the page says which, and builds are told `awaiting_approval` with the reason in `waiting_for` |
| `signed` | Signed | Never |
| `rejected` | Rejected, or Withdrawn if the author took it back | Never |
| `expired` | Not reviewed | Never |
| `failed` | Couldn't finish | Never. The person uploads it again |

## Limits

| Limit | Value |
|---|---|
| File types | `.ps1`, `.psm1`, `.psd1` and `.ps1xml`. Office files with macros, and `.exe`, `.dll`, `.ocx` and `.msi` files, if they're turned on. Administrators can limit these for each person |
| File size | 20 MB, or 50 MB for a program or installer |
| Upload size and count | 100 MB and 20 files. A folder can have 1,000 files, sent one at a time |
| Uploads being received at the same time | 2. Others wait their turn |
| Files being checked, or waiting to be, for each person | 50 |
| What one person or build can send | 5 GB in 24 hours, unless whoever runs the server chooses from 1 to 1,000. Files sent with an API token count towards whoever made it |
| Reviewers' list | 5,000 requests, soonest deadline first. After somebody's first 20, the rest of theirs come after everyone else's |
| Files being checked at the same time | 6 on Azure, and 3 elsewhere, unless you change it. Folders use two thirds of the places. A program or installer uses them all, because checking one holds a few copies of it in memory |
| Checks an hour | About 300. That's how many containers Azure lets a subscription create, unless Microsoft raises it. After that, files wait |
| Time a file can wait to be checked | No limit. If a restart interrupts its checks, they start again |
| Time to start a sandbox | 3 minutes. After that, Brigalow starts another, up to three in all |
| Time a script may run | 45 seconds |
| Findings kept | 200, most serious first |
| Source shown on one page | 5,000 lines |
| Inside an Office file | 5,000 parts and 200 MB once unpacked, 20 MB of macro project with 10,000 parts, and 10 MB of code |
| Inside an installer | 10,000 parts, 100,000 rows in each table, and 50 MB of text in the tables Brigalow reads, counting a text each time a row uses it. A new upload over a limit isn't accepted. Its page shows up to 5,000 files and 5,000 Windows settings, and counts the rest. If it holds more than 400 MB once unpacked, the malware scan can't finish and it isn't signed |

## The checks

This is how a script is checked. Office files, programs and installers get the same malware scan, threat lists and ATT&CK links. The sections below say what's different for them.

![How a script is checked](diagrams/scan.png)

| Check | How | What it reports |
|---|---|---|
| Malware | ClamAV, with its list of known malware built into the image | The name of any match, and whether the scan finished |
| Code | PowerShell's own parser, then about 30 rules | Findings, each with a line number |
| Threat lists | Finds every domain, address and link, including simply hidden ones, and compares them and the file with your feeds | Whether anything matched, what was compared, and with which lists. For an Office file, it compares only addresses in the macros and forms. For a program or installer, it compares the web addresses it can read |
| MITRE ATT&CK | Links each finding to the techniques it's related to | Technique numbers. They never change the result |
| Behaviour | Runs it as an ordinary user with no network, and records system calls | Programs started, files written or deleted, connections tried, and commands the sandbox doesn't have |

Data files (`.psd1`) are parsed and scanned but not run. Nor are formatting files (`.ps1xml`). Brigalow takes the code out of one and reads it with the same rules, and a person always approves it.

## Office files with macros

This is off unless you set `macros = true` for a project. Then the portal also accepts `.docm`, `.dotm`, `.xlsm`, `.xltm`, `.xlam`, `.pptm`, `.potm`, `.ppam` and `.ppsm`. They use the same page, malware scan, threat lists, approvals and audit log as scripts. This is what differs:

| Step | What happens |
|---|---|
| **Read** | Brigalow reads the file itself and strictly. If any part could be understood in two ways, it refuses the file, because Office might understand it differently |
| **Refuse** | Older formats, files with a password, Excel 4.0 macro sheets, documents already signed as a whole, and files with no macros. The page says what to do about each |
| **Scan** | ClamAV scans the file in a new container. It isn't opened or run there, because the sandbox is Linux and has no Office |
| **Look for risks** | Almost 30 rules look at the code and the file: macros that run by themselves, start programs, use the internet or hide text, hidden modules, and links to other files |
| **Say what it can do** | Fixed rules list what the code can do in plain words, what they can't tell, and what they didn't recognise. It's for the reviewer to read, and decides nothing |
| **Review** | A person decides unless the checks block the file, even if nothing was found. They see all the code, with the line numbers Office's editor shows, and the plain English text Brigalow finds in forms. Pictures and other data in a form are signed but not shown |

A reviewer who downloads the code gets a text file, never the Office file, so nothing they open can run.

## Programs and installers

This is off unless you set `programs = true` for a project. Then the portal also accepts `.exe`, `.dll`, `.ocx` and `.msi` files. They use the same page, malware scan, threat lists, approvals and audit log as scripts. This is what differs:

| Step | What happens |
|---|---|
| **Ask** | The uploader has to say where it came from, or the upload is refused. The answer is kept with the file and in the audit log |
| **Refuse** | Files that are already signed, so that Brigalow never replaces a maker's signature. Also drivers, patches, transforms, files that aren't what their name says, and other formats such as `.zip` and `.msix`. The page says what to do about each |
| **Scan** | ClamAV scans the file in a new container, and unpacks an installer to look inside. It isn't run there, because the sandbox is Linux |
| **Read** | Brigalow's server reads the file itself, not the sandbox. The code that does it is written in safe Rust, checks every number before using it and stops at fixed limits. Every build tests it with damaged files. What it reads is saved, so opening the page never means reading the file again |
| **Look for risks** | About 25 rules. For a program, they look for a missing maker, a well-known maker's name without its signature, packed code, extra data on the end, and signs that it can change other programs, watch keys, add services or use the internet. For an installer, they look at everything it runs, and at services, start-up entries, added certificates and files kept outside it |
| **Block** | Malware or a threat list match, as for scripts. An installer is also blocked if it would run a hidden PowerShell command, download code and run it, use a tool often misused to load malware, change Microsoft Defender, or make Windows start one program in place of another. Text inside a compiled program never blocks it, because it may only be a message |
| **Review** | A person decides unless the checks block it, even if nothing was found. They see what the uploader said and what the file says about itself. For an installer, they also see every command and script it runs, and its services, settings, files and web addresses |

A reviewer can download a copy to test on a spare computer. Its name ends in `.unsigned`, so it can't be started by accident.

::: note
**Signing an installer doesn't sign the files inside it,** and apart from the malware scan, Brigalow doesn't check them. Get the program signed first, build the installer with the signed copy, then get the installer signed.
:::

## The verdict

| Evidence | Result |
|---|---|
| Malware, a match with a threat list, or any other high finding | **Block** |
| Any medium finding, any recorded behaviour, a run that didn't finish, or a command the sandbox doesn't have | **Review**. You can choose to trust 40 Windows commands that only read, or to have a person read every script |
| An Office file, program or installer with no high finding | **Review**, always |
| A script with only low findings, or none | **Sign** |
| The report is missing, late, too large, or doesn't match this file | **Fail.** Nothing is signed |

The report must carry the random number Brigalow made for this scan and the file's exact fingerprint. An old or swapped report is refused.

## After a file is signed

![How threat lists are used](diagrams/threat-flow.png)

Brigalow keeps a note of what each file mentions. When a threat list changes, it compares signed files again. A match stops downloads, adds an audit entry, and emails administrators and whoever has a copy. It can't reach copies that are already on computers. If the list takes the entry out again, the files stay blocked until an administrator says why it was wrong.

Each day, Brigalow also checks the signed files it still keeps against its newest rules and list of malware. One sandbox scans up to 100 at once and reads the scripts. It never runs them. Brigalow reads the macros and programs itself.

Brigalow can't reach copies on computers, but it can make a **block list** for App Control for Business. That names exactly the files that are now blocked, so nobody has to stop trusting the certificate and everything else signed with it. Stopping a file covers every signed copy of it, and Brigalow won't sign the same file again.

| What it finds | What happens |
|---|---|
| Malware, or something that's always blocked | **Now blocked.** Nobody can download it. Administrators, its owner and whoever uploaded it get an email |
| Nothing, but a person decides nobody should use it | **Now blocked,** with their reason. They can be an administrator, a reviewer, whoever uploaded it or its owner |
| A script it signed by itself, which would now go to a person | **Needs a reviewer.** It can still be downloaded. A reviewer reads it, then says it's fine or stops it |

## Rejections and other explanations

Every finished upload shows a panel that says what happened, why, who decided, when, and what to do next. A rejection can't be saved without a reason of up to 1,000 characters. Decisions are stored in a table that can only be added to.

# Signing

## How a script is signed

![How a signature is made](diagrams/sign-make.png)

1. Brigalow reads the script in the encoding it was saved in, and works out Microsoft's standard fingerprint for PowerShell.
2. It creates a signing request that names the policy, key and requester. The decision and its audit entry are saved together before the HSM is contacted.
3. The HSM signs, and Brigalow checks the answer against the public key.
4. If the policy asks for a timestamp, Brigalow gets one and checks it. If one service doesn't answer, it asks the next, if you've named more. If it can't get one, the request fails.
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
**Tested in Excel, Word and PowerPoint 2024 on 24 December 2026.** Office ran signed files of all eight types and refused unsigned or altered ones. A signed workbook's form was shown and used. When we added a different compiled copy after signing, Office ignored it and ran the signed code. The results are in `docs/proof/office-macros`. Excel in Microsoft 365 Apps also ran signed files and refused the others (`docs/proof/microsoft-365-apps`). We haven't finished testing Word and PowerPoint there, or tested older or 32-bit versions, so use SOP 19 to test yours.
:::

## How a program or installer is signed

1. Brigalow works out the fingerprint Windows expects, which is Microsoft Authenticode with SHA-256. The policy can ask for SHA-384 or SHA-512 instead.
   - **Programs and libraries (PE files).** It covers the whole file except the checksum and the place for the signature.
   - **Installers (MSI files).** It covers everything stored in the file, along with the names, sizes and times.
2. The HSM signs it, with the same key, policies and timestamp service as scripts.
3. Brigalow puts the signature in a copy of the file. A program gets it on the end, and its checksum is worked out again. An installer gets it inside, next to a second item called `MsiDigitalSignatureEx`, which covers the names, sizes and times. Without that one, two files inside an installer could swap names and keep the signature.

An installer's signature also holds the file's name. Windows opens a copy of an installer under a made-up name, and shows that to the administrator unless the signature gives the real one.

::: good
**Tested on Windows on 24 December 2026.** With App Control on, signed programs and installers ran, and unsigned or altered ones didn't. **Without App Control, unsigned and altered programs still ran,** because Windows doesn't check a program's signature by itself. The results are in `docs/proof/windows-lab`. A separate tool, `osslsigncode`, accepts the signatures too, including on the real 7-Zip installer. We saw the same on Windows 11.
:::

## Keys

![The life of a signing key](diagrams/key-life.png)

| Where keys can live | Used for | Status |
|---|---|---|
| Azure Key Vault Premium | The script portal on Azure | Tested on Azure |
| Azure Artifact Signing | Optional. Certificates managed by Microsoft | Tested on Azure |
| Your own HSM, through PKCS#11 | Running Brigalow yourself | Tested with SoftHSM2, not with vendor hardware |
| Software keys | Development only. Production mode refuses them | Tested |

Each key has one purpose: the portal, releases, tests or provenance. A key can't be used for another.

## Policies and approvals

| Rule | Detail |
|---|---|
| Who may approve | Named people, or anyone with the Approver role |
| How many | Up to 32. One rejection ends it |
| How long | Up to 7 days |
| Who can't | The requester, and key custodians |

## Signing other files

Build systems can send a file's fingerprint instead of the file, using the `brig` tool, a GitHub Action or the PKCS#11 module. Brigalow checks who's asking and whether policy allows it, then signs. **It doesn't see or scan the file.** These requests use separate keys, so they can't produce the signature that portal files get.

This is also how to sign a program bigger than 50 MB, using `signtool`, `osslsigncode` or `jsign` with the PKCS#11 module.

# Information it keeps

![The main records and how they connect](diagrams/data-model.png)

| Table | Holds | Can it change? |
|---|---|---|
| `organisations`, `projects` | Names and IDs | Add only. An operator can correct an organisation's name, which is logged |
| `signing_keys` | Public key, certificates, state and purpose | State moves forward |
| `policies` | Signing rules | Never edited |
| `script_intakes` | The uploaded file, its fingerprint, scan report, verdict and ticket number, and where a program came from | State moves forward. The file can be erased once its period ends, but never changed |
| `script_readings` | What Brigalow read in each program or installer, for its page to show | Deleted with the file |
| `sign_requests` | Who asked, under which policy, and the signature | State moves forward |
| `approval_decisions` | Who, when, yes or no, and why | Add only |
| `changed_minds` | Who rejected a file they'd approved earlier, when and why | Add only |
| `retention_changes` | How long files are kept, who chose that and when it starts | Add only |
| `access` | Roles and file types given in Brigalow, and blocks | Yes, by administrators |
| `project_roles` | Roles that somebody has in one project only, who gave each one and when, and whether it came from a group | Yes, by administrators, and at sign-in |
| `people` | Names and sign-ins, to show on pages, and which of a policy's directory groups they're in | Updated at sign-in |
| `credentials` | Hashes of sessions and API tokens | Can be revoked. Sessions are deleted 30 days after they end |
| `audit_entries` | What was done, and by whom. The *Administrator Guide*, guide 5, says what's left out | Add only |
| `event_feeds` | The last entry each SIEM accepted | Yes, by the feed |
| `outbox`, `mail_status` | Emails waiting to go, and whether sending works | Yes, by the scheduler |
| `webhook_outbox` | Messages that another system hasn't got yet: IDs, the event, and how often each was tried | Yes, by the sender. A row goes once its message has arrived or been given up |
| `threat_feeds`, `indicators`, `techniques` | Each list, and how far it has got | Yes, as each list says |
| `script_observables` | The fingerprints of each file, and the addresses it mentions | Add only |
| `fingerprints` | The hash Windows works out for each file, for the block list. It's kept after the file is erased | Add only |
| `late_matches` | Signed files that were listed later | Add only |
| `rechecks` | When each signed file was last checked again, what was found, and who read it | Yes, by the scheduler and by reviewers |
| `file_owners` | Who looks after a signed file, if an administrator gave it to somebody. Any other belongs to whoever sent it | Yes. The audit log keeps the old one |
| `review_periods` | How often owners are asked, who chose that and when | Add only |
| `still_needed` | Each time an owner said that a file is still needed, and why | Add only |
| `files_due` | The files to ask about now | Yes, every hour |
| `rate_limits` | Recent request counts | Yes, and old ones are cleared |

Some names say *script* because scripts came first. Those tables hold every kind of upload. A few tables aren't listed: folders, files kept past their period, used request IDs, release windows, signed checkpoints, and records for the optional certificate authority.

**Keeping organisations apart.** Every table that holds an organisation's data records which one it belongs to. The database itself enforces that, so a mistake in the code can't show one organisation another's data.

**Personal information.** Names, sign-in names, what people did and when. Scripts and programs may contain more, and Office files can contain anything that was in the document. Files are kept for good unless an administrator chooses a period on the **Retention** page. Then the file is deleted, and the record of what happened stays. Agree how long with your records team.

**Directory groups.** At sign-in, the sign-in service sends the list of somebody's groups. Brigalow uses it to work out their roles, and then keeps only the groups that a signing policy names as approvers, or a policy that waits for a second administrator. It needs them to check again, before it signs, that whoever approved a file is still in the group. Without such a policy, no groups are kept. Each one is kept as the sign-in service's issuer and the group's ID or name. No page shows who's in which group, and only people who can read the database itself can see it, or a backup of it. **Users** only says if a policy's group has too few people. The list is replaced at every sign-in, and cleared when somebody is blocked. If they never sign in again and nobody blocks them, it stays with their name until somebody deletes their row.

# What it connects to

| Connects to | Why | How it signs in | What's sent | If it's down |
|---|---|---|---|---|
| Microsoft Entra ID | Sign-in | OpenID Connect with PKCE | Nothing about uploads | Nobody new can sign in |
| Azure Key Vault | Signing, and its own passwords | Managed identity, over a private connection | A fingerprint | Nothing can be signed, and approved files wait for up to 24 hours. The site stays open, but can't start |
| Azure Container Instances | Sandboxes | Managed identity | The uploaded file, inside your network | Uploads can't be checked |
| Azure Monitor, through a data collection endpoint and rule | Sentinel | Managed identity | Audit entries | Brigalow keeps its place and catches up |
| Splunk, HTTPS, syslog | Other SIEMs | A token, or TLS | Audit entries | The same |
| Microsoft Graph (optional) | Email | Managed identity. For a mailbox in another tenant, an app that trusts it | Names, file names, reasons and links | Emails wait, and are sent later if they still matter |
| TAXII 2.1 feeds (optional) | Threat lists | A password or token, kept in Key Vault | Nothing about uploads | The last copy is used, and each file's page says so |
| Timestamp services, up to four | Proof of when | None | A fingerprint of the signature | The next one is asked. If none answers, files that need one can't be signed |
| Azure Artifact Signing (optional) | Another way to sign | Managed identity | A fingerprint | Requests that use it fail |
| Your own checks, called gates (optional) | Extra rules before signing | A shared secret | IDs, the requester's verified details and the fingerprint | The request is refused |

## The API

| Request | Does |
|---|---|
| `POST /v1/orgs/{org}/projects/{project}/scripts` | Uploads a file. For a program or installer, `origin` says where it came from, and is required |
| `GET /v1/orgs/{org}/scripts/{id}` | Gets its status. `waiting_for` says which service or key an approved file is waiting for, and is empty otherwise. `has_attestation` says whether there's a signed build record to download. For an Office file, `macros` says what its code can do, in the same lines as its page: `may_be_incomplete`, `can`, `cannot_tell`, `not_recognised`, `not_recognised_means` and `cannot_see`. Something under `not_recognised` can still be in the code. It's empty for other files, until the checks finish, and once the file is deleted. It isn't a verdict, so don't let a build decide by it |
| `GET /v1/orgs/{org}/scripts/{id}/signed` | Downloads the signed copy |
| `GET /v1/orgs/{org}/scripts/{id}/attestation` | Downloads the signed build record, for a file from a build under a policy with a key for build records. 404 if it has none, 409 if it can't be downloaded now, and 410 once the file is deleted |
| `POST /v1/orgs/{org}/projects/{project}/policies` | Creates a policy, and answers 201. If the site asks for a second person, it answers 202: the policy waits, and can't be used or found until somebody confirms it on the **Policies** page. `people_and_tokens` lets people and API tokens use a policy for uploads that has a key for build records, without a record. It's off if it's left out |
| `POST /v1/orgs/{org}/projects/{project}/keys` | Registers a key |
| `POST /v1/orgs/{org}/keys/{key}/csr`, `/certificate`, `/activate`, `/disable`, `/retire` | Moves a key through its life. `/activate` takes `seen`, the SHA-256 of the certificate you've looked at. Without it, you must have loaded that certificate yourself. If the site asks for a second person, that's the one person who can't, so send `seen` |
| `POST /v1/orgs/{org}/tokens` | Creates an API token |
| `GET /healthz`, `GET /livez` | Shows whether it's healthy, or running |

# Who can do what

![Signing in](diagrams/signin.png)

Entra ID says who someone is and which groups they're in. Brigalow turns groups into roles, adds any roles an administrator has given, and removes everything if the person is blocked.

| Role | Can | Can't |
|---|---|---|
| Submitter | Upload, and see their own uploads | See other people's, or approve |
| Approver | See every upload, and decide on other people's | Decide on one they sent themselves. Brigalow can't tell who wrote a file that came from a build or through an API token |
| Auditor | See everything, including the audit log | Change anything |
| Project administrator | See every upload, and create projects and policies | Manage people |
| Administrator | Manage people and projects, and read the audit log | Change their own access, or manage keys |
| Key custodian | Manage keys | Upload or approve, ever |

**A role counts for the whole organisation, or for one project.** Submitter, Approver, Auditor and Project administrator can be given for one project, by an administrator or by a group. People who only have such roles see that project's files and what they sent themselves. The database leaves out the rest. The audit log, threat lists, retention, email and **Users** stay closed to them, because those are about the whole organisation. If somebody has both kinds, the wider one counts. `docs/decisions/0023-teams.md` has the reasons, and the *Administrator Guide*, guide 15, how to use it.

Before a decision, and before anything that gives someone or something more power, Brigalow sends the browser through sign-in again unless the last answer is under five minutes old. What the person sent waits in the server's memory, tied to that browser and that account, and is used only if the new answer still has every role they had. This needs no directory permission, so there's no standing right to read your groups. The choice is explained in `docs/decisions/0017-checking-access-again.md`. When a file needs two approvals, whoever gave the first is checked again when the last one comes, from what their latest sign-in showed. `docs/decisions/0018-two-approvals.md` says exactly what that does and doesn't guarantee.

Pipelines use a short-lived identity from the build system, or an API token limited to one project and one policy. They can upload, but risky scripts, and all Office files, programs and installers, still wait for a person. They can never approve.

# The audit log

![The audit log and its copies](diagrams/audit-chain.png)

| Part of an entry | Meaning |
|---|---|
| `seq` | Its number, starting at 1 with no gaps |
| `at` | When, in UTC |
| `actor` | Who, by permanent ID. Their name can change, and `person.renamed` records that |
| `action` | What they did, such as `script.uploaded` |
| `subject` | What they did it to |
| `details` | More about it, such as where a program came from. Never a file's contents |
| `prev_hash`, `entry_hash` | The link to the entry before, and this entry's own fingerprint |

**What the chain proves.** Changing, moving or removing an entry breaks every link after it. Anyone can check that with `brig audit verify`, without trusting the server.

**What it doesn't prove.** Someone with full control of the database could remove the newest entries, or rebuild the whole chain. A second copy shows that: your SIEM's, or a signed checkpoint. Checkpoints can use a key in your own HSM or in Key Vault, but we've tested Key Vault only with a stand-in and our Azure templates don't set it up. On Azure, use the SIEM.

# Things it does by itself

Brigalow has its own scheduler, so it doesn't need another service to remind people or update lists. What it has to do is kept in the database, so a restart loses nothing and repeats nothing.

![How a reviewer hears about a script](diagrams/mail-flow.png)

| Job | How often |
|---|---|
| Look for emails to send, reminders that are due and warnings for administrators | Every 20 seconds |
| List the signed files whose owners have to say whether they're still needed, if the organisation has them asked | Every hour, and when the server starts |
| Send audit entries to each SIEM | Every 5 seconds |
| Look for threat lists that are due an update | Every 30 seconds. Each list is fetched every hour unless you change it |
| Compare signed files with threat lists again | Every 30 seconds |
| Close requests nobody decided | Every second |
| Say which files are being checked, and carry on with any a restart interrupted | Every 20 seconds |
| Delete sandboxes that a restart left behind | Every 10 minutes |
| Check signed files again with the newest rules and list of malware | Every day. All of them if either has changed, or a few to find out |
| Delete files past their period, if an administrator has chosen one | Every minute |

Each email has a unique reason, such as "this reviewer, this file, 24-hour reminder", and a reason is only ever used once. New items wait 45 seconds, so several uploads together make one email.

# Running on Azure

![What the templates create in Azure](diagrams/azure.png)

The *Azure Deployment Guide* has the network, permissions and sizes in detail. The main points:

- Everything is in one Australian region.
- The database and sandboxes have no public address, and Key Vault refuses everyone outside Brigalow's network.
- The website accepts connections only from networks you list.
- Brigalow signs in to Azure with a managed identity, so there's no password to leak. The few passwords it can't avoid, such as the database's, are in Key Vault.
- One copy runs at a time.

![A production design to aim for](diagrams/azure-production.png)

The second picture is what we recommend for production. The templates have an option for each part that's different, apart from the firewall itself and the connection to it, which your network team makes. Those options are written and the templates compile, but nobody has deployed them in Azure yet. Two things differ from a fully closed design: the registry that sandboxes come from stays on the internet, and Brigalow itself still runs as one copy.

# Running it day to day

| If this fails | What happens | Is anything signed wrongly? |
|---|---|---|
| Brigalow restarts while it's checking a file | The new copy starts the checks again from the beginning. After a crash, that takes about two minutes. A file cut off three times is marked **Couldn't finish**, in case it's the cause | No |
| Brigalow is told to stop while somebody is uploading | It gives requests that are under way 8 seconds, then hands over its work and stops. An upload cut off has to be sent again, and nothing of it is kept | No |
| Brigalow restarts while something waits for approval | Nothing is lost | No |
| Brigalow stops during the first try to sign an approved file | An upload is tried once more, about ten minutes later. If that's cut off too, it couldn't finish, in case it's the cause. A fingerprint fails, because the build can ask again | No. The vault's log may show an extra signature |
| The connection drops while the HSM is signing | An uploaded file waits, and Brigalow signs it again later. A fingerprint fails, because the build can ask again | No. Nobody gets the first signature, but the vault's log may show it |
| Somebody turns off one project's key in the vault | That project's files wait for up to 24 hours, and its pages say why. The other projects go on signing, also after a restart. With only one project, Brigalow doesn't start until the key is on again or taken out of the settings | No. Nothing is signed with another key instead |
| A sandbox doesn't start, or fails during a check | Brigalow tries again in a new one. If that doesn't work either, the file couldn't finish | No |
| Your own HSM restarts, or the network to it breaks | Brigalow connects again by itself, with at least five seconds between tries. If the HSM refuses the PIN, it stops after one try so that the account isn't locked, and a person has to put the PIN right and restart Brigalow. If the HSM doesn't say why a login failed, it waits longer each time and stops after five. Tried with a software HSM only | No |
| The timestamp service or the HSM doesn't answer | Brigalow asks the next timestamp service, if you've named more than one, and asks the one that failed last for five minutes. If none answers, it asks them all up to four times within a minute. Then an uploaded file waits, with its approval, and Brigalow tries again: after half a minute at first, and up to ten minutes apart later. It checks that a timestamp service is back before it uses the key again. New work is signed before files that have waited. A person can stop it while it waits. Before it's signed, everyone who approved it is checked again, and if too few are left it goes back to the reviewers. After 24 hours the file couldn't finish. A fingerprint that a build sent to be signed doesn't wait, because the build can ask again | No. The vault's log may show an extra signature |
| The database stops | The site is down | No |
| The SIEM stops | Entries wait and catch up later | No |

**Speed.** On Azure, small scripts usually finished in one to two minutes, most of which is starting the container. Programs and installers are checked one at a time, so several together take longer.

**One copy only.** Sign-ins that are partway through are kept in memory, so two copies would confuse them. An upgrade interrupts anyone who is signing in at that moment.

**Health.** `/livez` says the program is running. Azure sends people to the site while it does. `/healthz` also checks the database and the signing key, so watch that one. It also says if one project's key is off in the vault while the others work. Brigalow doesn't answer at all until it has reached the database and the vault.

# Where information is kept

| Information | Where | Leaves Australia? |
|---|---|---|
| Uploaded files, decisions, audit log, names | Database in your region | No |
| Backups | The same region | No |
| Signing key and passwords | Key Vault in your region | No |
| Audit entries for Sentinel | Log Analytics in your region | No |
| Audit entries for another SIEM | Wherever it's hosted. They include names, file names, where programs came from, and reviewers' reasons | That depends on your SIEM |
| Sign-in | Microsoft Entra ID | That depends on your Microsoft tenant, not Brigalow |
| Emails | Your Microsoft 365 tenant | That depends on your Microsoft tenant |
| Fingerprint for a timestamp | The timestamp service you choose | Possibly |
| Fingerprint for Artifact Signing | Japan East, if you turn it on | Yes |

A fingerprint can't be turned back into a file.

# Assumptions, limits and risks

## Assumptions

- Staff have accounts in Microsoft Entra ID, protected with multi-factor authentication.
- You have a certificate authority, and can put its certificates on your computers.
- Windows and Office are set up to enforce signing. For programs and installers, that means App Control. Brigalow can't do that part.

## Known limits

| Limit | Effect | What to do for now |
|---|---|---|
| One copy at a time | A short interruption for upgrades | Upgrade outside busy hours |
| The usual sandbox is Linux | Windows-only commands can't be tried, so they go to a reviewer | Expect more reviews for administration scripts, or turn on the Windows sandbox (SOP 23). It takes about six minutes a script and doesn't see everything |
| An auditor with a role in one project can't read the audit log | An entry doesn't say which project it's about | Have an auditor for the whole organisation look something up |
| Several projects for uploads haven't been tried in Azure yet | Something may need a correction the first time | Try it on your test site first |
| Files are kept until an administrator chooses a period | Uploads build up | Agree a period with your records team, then set it (SOP 21) |
| Signed checkpoints with a Key Vault key have only been tested with a stand-in | Our Azure templates don't set them up | Connect a SIEM |
| Malware signatures refresh only when the image is rebuilt | They can go out of date | SOP 12 |
| Not fully tested with Word and PowerPoint in Microsoft 365 Apps, or with App Control sent by Group Policy or Intune | They may behave differently | Test with yours in a pilot |
| Macros, programs and installers can't be run in the sandbox | A person has to decide on every one | Allow time for reviews. Choose reviewers who read VBA, and agree how they'll check where a program came from |
| Brigalow doesn't read the files inside an installer | A reviewer can't see what they do | Get each program signed before it goes in an installer |
| Programs and installers are checked one at a time | A large batch holds up everyone else's uploads for a while | Upload a few at a time |
| Programs over 50 MB can't be uploaded | They can only be signed by fingerprint, which skips the portal's checks | Decide who may do that, and keep it to trusted build systems |
| The list of what a macro can do comes from fixed rules | It misses what they don't know, and can't see code that's put together as it runs | Reviewers read all of the code, as the page says |
| A macro signature doesn't cover cells, text or pictures | Code that takes a command from a cell can be redirected | Reviewers are told to look for it |

## Risks

| Risk | Likelihood | Harm | Response |
|---|---|---|---|
| Reviewers approve without reading | Medium | High | Choose people who read PowerShell, and VBA if you sign macros. For programs, choose people who'll check where each one came from. Check a sample of approvals each quarter |
| Someone with Azure Owner changes what's running | Low | High | Make that access temporary, and alert on changes |
| A malicious file is signed | Low | High | App Control, endpoint protection and a quick response (SOP 4) |
| The certificate expires without a plan | Medium | Medium | Timestamps, and a reminder two months ahead |
| Nobody outside the project has tested its security | Certain | Unknown | Commission an independent test before you rely on it |

The likelihoods are our judgement. Replace them with your own.

## Decisions made

| Decision | Why | Recorded in |
|---|---|---|
| Accept whole files, as an option you turn on | Checking a file needs its contents | `docs/decisions/0004` |
| Automatic signing uses an allowlist | A quiet run on Linux proves little about Windows | `docs/decisions/0004` |
| Blocks can't be overridden | An override would become the normal way through | `docs/decisions/0004` |
| Azure Artifact Signing is optional | It has no Australian region, and its certificate changes daily | `docs/decisions/0005` |
| A person approves every macro, and compiled code is removed | Brigalow can't run macros, and the compiled copy can differ from what was read | `docs/decisions/0006` |
| A person approves every program and installer, and the uploader says where it came from | Nobody can read a finished program, and the sandbox can't run one | `docs/decisions/0007` |
| Files past their review date stay signed | A forgotten email mustn't break somebody's script. They're listed as overdue instead | `docs/decisions/0022` |
| Roles in one project, and the database keeps to them | Large organisations have teams that may not know about each other's work | `docs/decisions/0023` |
| Files that are already signed are refused | Signing again would put your name where the maker's was | `docs/decisions/0007` |
| Old files are deleted only after an administrator chooses a period, and only the file goes | Records rules differ, and people still need to see why something was signed | `docs/decisions/0008` |
| Key custodian comes only from the identity provider | Running the site should never lead to the keys | `docs/threat-model.md` |

# Requirements and their tests

| Requirement | Tests |
|---|---|
| F1 Upload | AT-SCR-02, AT-SCR-08, AT-SCR-09, AT-SCR-10, AT-SCR-11, AT-SCR-12 |
| F2 Checks | AT-SCR-05, AT-SCR-06 |
| F3 Automatic signing | AT-SCR-02 |
| F4 Second person | AT-SCR-03, AT-APR-01, AT-APR-02 |
| F5 Blocks | AT-SCR-05, AT-SCR-08 |
| F6 Reasons | AT-SCR-07 |
| F7 Standard signatures | AT-SCR-01, AT-PRG-01, and the Windows results in `docs/proof` |
| F8 People | AT-USR-01. What each person can upload: AT-SCR-08, AT-MAC-03, AT-PRG-04 |
| F9 Audit log | AT-LOG-01, AT-AUD-01 |
| F10 SIEM | AT-SIEM-01, and the Azure results in `docs/proof/operations` and `docs/proof/windows-lab` |
| F11 Email | AT-MAIL-01, against a stand-in for Microsoft Graph |
| F12 Threat lists | AT-INTEL-01, against a stand-in TAXII server |
| F13 Office macros | AT-MAC-01 to AT-MAC-07, and the Office results in `docs/proof/office-macros` |
| F14 Programs and installers | AT-PRG-01 to AT-PRG-04, and the Windows results in `docs/proof/windows-lab` |
| N1 Keys can't be copied | AT-KEY-03, with a software HSM. On Azure, Brigalow refuses to start with a key that can be exported |
| N2 Data stays in Australia | The templates refuse other regions. There's no automated test |
| N3 Fail closed | AT-SCR-05, AT-GATE-01 |
| N4 Tamper evidence | AT-AUD-01, AT-AUD-02 |
| N5 Size | AT-SCR-08. The sandbox test, AT-SCR-06, includes a program of nearly 50 MB |
| N6, N7 Easy to use | AT-HELP-01 for the guides, and AT-A11Y-01 for every page. Whether it's easy to use is checked by hand |

Each test is described in `docs/acceptance-tests.md` in the repository.

# Settings and words

## Main settings

| Setting | What it does |
|---|---|
| `mode` | `production` or `lab`. Production refuses software keys |
| `backend` | Where keys live: `azure_key_vault`, `pkcs11` or `software` |
| `[key_vault]` | The vault's address, and which keys belong to which project |
| `[intake.scanner]` | How sandboxes are started |
| `[[intake.bindings]]` | Which policies the portal uses, with another one for Office files (`macro_policy`) or programs (`program_policy`) if you like, and whether it accepts Office files (`macros`), and programs and installers (`programs`) |
| `group_projects` | In the identity file, beside `group_roles`: which group gives which role in which project. Empty unless you set it |
| `[tsa]` | The timestamp service and its certificate. For two to four services, asked in order, `[[tsa]]` for each |
| `[[trust_anchors]]` | Root certificates that signing certificates must lead to |
| `[[siem]]` | Where to send the audit log |
| `[[email]]` | The mailbox to send from, the time zone and when to remind people |
| `[[threat_feeds]]` | Each threat list, and what to do about a match |
| `[[notifications]]` | Another system to tell when something happens |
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
| **PE, MSI** | The file formats of Windows programs and libraries, and of Windows installers |
| **PKCE** | A protection against someone intercepting a sign-in |
| **PKCS#11** | The standard way for programs to talk to an HSM |
| **RFC 3161** | The standard for timestamps |
| **SIEM** | A security team's system for watching logs |
| **TAXII, STIX** | The standard ways to share threat lists, and to describe what's in them |
| **V3 signature** | Microsoft's newest kind of signature for macros |
