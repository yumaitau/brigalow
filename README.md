# Brigalow

Brigalow checks files, asks a person when it matters, and signs them with a key nobody can copy. With the right settings, Windows then refuses scripts, macros and programs that aren't signed. It's open source, and you run it yourself.

[![A train carries a signed PowerShell script past a railway signal. Watch Brigalow in 50 seconds.](docs/film/cover.png)](https://films.middler.io/brigalow)

**[Watch the film](https://films.middler.io/brigalow)** (50 seconds, with music). One script can change every computer. Who approved it? [See what the film shows and how it was made](docs/film/README.md).

| What it signs | How | Default |
| --- | --- | --- |
| **PowerShell scripts** | People upload them in a browser. Harmless ones are signed straight away, risky ones go to a reviewer, and dangerous ones are blocked | On when you set up the portal |
| **Macros in Word, Excel and PowerPoint files** | The same way. A person reads every one | Off |
| **Programs and installers** (`.exe`, `.dll`, `.ocx`, `.msi`) | The same way. A person approves every one | Off |
| **Anything from a build system** | The build sends only a fingerprint, and the file stays where it is. Brigalow checks who's asking and what your policy allows | On |

Signing keys stay in a hardware security module (HSM), and uploads, decisions, signatures and downloads go into a log. Entries are linked, so a change shows when you compare it with a saved checkpoint or the copy in your SIEM.

**It's for** organisations that want only approved scripts, macros and programs to run, and for teams who want signing keys off laptops and build servers.

![The Brigalow overview: a request that needs a decision, and a table of recent uploads with what happened to each](docs/documents/images/overview.png)

**Where it's up to.** It runs in Azure. We tested it from start to finish [on real Windows computers](#proof), with made-up accounts that we ran ourselves. No outside company has tested its security yet, so arrange that before you rely on it. The [roadmap](ROADMAP.md) says what's done and what isn't.

## Get started

- **See it.** Read the [guides](#guides) below, or the [demo playbook](docs/documents/Brigalow-Demo-Playbook.pdf).
- **Set up the portal in Azure.** [The Azure guide](docs/guides/azure-setup.md) goes from an empty subscription to a working site: the resources, Microsoft Entra ID, a certificate for the signing key, and who approves what.
- **Install it without internet access.** [Pack a folder, carry it across and install from that](docs/guides/offline.md), with Docker on your own servers
- **Get a signing certificate.** [What it is, who gives you one and what to ask for](docs/guides/signing-certificate.md). Start here if signing is new to you
- **Try one signature on your own computer.** A throwaway lab signs a test file, then checks it with OpenSSL. [First-signature guide](docs/getting-started.md)
- **Connect a build.** [First client request](docs/getting-started.md#sign-your-own-artifact) · [GitHub Actions](docs/integrations/github-actions.md) · [osslsigncode, jsign, cosign and GPG](docs/integrations/pkcs11.md)
- **Find out what isn't signed yet.** [A report on a folder or file share](docs/guides/signing-report.md)
- **Sign scripts without leaving Visual Studio Code.** [What it looks like](docs/proof/vs-code/README.md). The steps are under **Help** in Brigalow
- **Sign thousands of files.** [Send a folder of any size from PowerShell](docs/guides/send-a-folder.md)
- **Check a signed file without Windows.** [`brig verify`](docs/guides/check-signed-files.md)
- **Run it on your own servers.** [Production setup](deploy/production/README.md) · [Operations](docs/operations.md) · [Threat map](docs/threat-model.md#operator-threat-map)

## Documents

Branded PDF and Word copies to read, share or adapt. [See them all](docs/documents/README.md).

- [How script signing works](docs/documents/Brigalow-How-Script-Signing-Works.pdf), in plain language, with words you can use to explain it
- [Test evidence](docs/documents/Brigalow-Test-Evidence.pdf): what we tested on Windows, Office and Azure, with pictures
- [User guide](docs/documents/Brigalow-User-Guide.pdf), [administrator guide](docs/documents/Brigalow-Administrator-Guide.pdf) and [operating procedures](docs/documents/Brigalow-Standard-Operating-Procedures.pdf)
- [Azure deployment guide](docs/documents/Brigalow-Azure-Deployment-Guide.pdf), [solution design](docs/documents/Brigalow-Solution-Design.pdf) and [security](docs/documents/Brigalow-Security.pdf)

**Using Confluence?** The same documents come as [Word pages to import](docs/confluence/README.md), and as [Markdown pages](docs/confluence/markdown), which you can also read here on GitHub.

## Guides

- [Get a script signed](#get-a-script-signed), for anyone who writes PowerShell
- [Review a script](#review-a-script), for approvers
- [Get Office macros signed](#get-office-macros-signed), for anyone with macros in Word, Excel or PowerPoint, and the people who review them
- [Get programs and installers signed](#get-programs-and-installers-signed), for anyone who builds or receives them, and the people who review them
- [Make Windows run only signed scripts](#make-windows-run-only-signed-scripts), and only signed programs, for the people who manage your PCs
- [Manage people and check the audit log](#manage-people-and-check-the-audit-log), for administrators and auditors
- [Send the audit log to your SIEM](docs/guides/siem.md), [send email](docs/guides/email.md), [check files against threat lists](docs/guides/threat-lists.md), [keep signing when a timestamp service is away](docs/guides/timestamps.md), [let build pipelines sign in without a password](docs/guides/pipelines.md) and [tell another system when something happens](docs/guides/webhooks.md), for the people who run it

The same guides are inside Brigalow. Choose **Help** at the top of any page to see the ones for your role.

The pictures use sample data. Sam uploads files and Alex reviews them.

### Get a script signed

**1. Sign in.** Open your Brigalow address and sign in with your normal work account. In the wrong account? Choose **Sign out**, then **Use a different account**.

**2. Upload your script.** Choose **Scripts** in the sidebar. Drag your files onto the box, or choose them, then select **Check and sign**. You can upload up to 20 `.ps1`, `.psm1`, `.psd1` or `.ps1xml` files at once, 20 MB each. For more, choose **Folders** and [send a whole folder](docs/proof/folders/README.md). If your team uses tickets, add the ticket or change number so people can search for it later.

![The Scripts page, with an upload box above a list of your uploads and their status](docs/documents/images/scripts.png)

**3. Wait a minute or two.** Brigalow scans the script for malware, reads the code and runs it in a sealed sandbox. The page updates by itself, and you can leave it.

**4. See what happened.**

| Status | What it means | What to do |
| --- | --- | --- |
| **Signed** | The checks found nothing risky, or a reviewer approved it | Download the signed copy |
| **Needs review** | It changes something, or does something we can't be sure about | Nothing. A reviewer will decide |
| **Blocked** | It does something Brigalow won't sign | Fix the lines marked "Stops signing" and upload it again |
| **Rejected** | A reviewer said no | Read their reason, make the change and upload it again |
| **Not reviewed** | Nobody decided in time | Upload it again and let a reviewer know |
| **Couldn't finish** | A check failed or ran out of time | Upload it again. Tell your administrator if it keeps happening |

**5. Download the signed copy.** Use this file, not your original. Changing even one character breaks the signature, so if you need to edit the script, edit your original and upload it again.

![A signed script, with a Download signed script button](docs/documents/images/signed.png)

**Not signed?** Open the script. The page says why, who decided, when, and what to do next. This one was rejected by a reviewer:

![A rejected script. It shows the reviewer's reason in full, their name, the date and time, and what to do next](docs/documents/images/rejected.png)

This one was blocked by the automatic checks, which nobody can override. It says which line is the problem:

![A blocked script. It downloads code and runs it, on line 2, and mentions an address on a threat list. It says who blocked it, when, and what to do next](docs/documents/images/blocked.png)

**Signed automatically:** scripts that only read, calculate or print, like this one:

```powershell
# Lists the ten largest files in a folder.
param([string]$Path = '.')
Get-ChildItem -Path $Path -File -Recurse |
    Sort-Object Length -Descending |
    Select-Object -First 10 Name, Length
```

Anything that changes a computer, such as restarting a service or deleting a file, goes to a reviewer.

### Review a script

**1. Open Approvals.** A number in the sidebar shows how many are waiting for you. Choose the one you want, or **Review the next file**.

![The Approvals page. One script is waiting for you, with a button that opens it. Two others are waiting for someone else, and it says who](docs/documents/images/approvals.png)

**2. Read the evidence, top to bottom.** Check who uploaded it, what the checks found, and the full source. Select a line number to jump to that line.

![A script waiting for review: when to decide by, who uploaded it, whether it matches any known threat, and the Approve and Reject buttons](docs/documents/images/review.png)

**3. Decide.** **Approve this script** and **Reject this script** stay at the bottom of the screen while you read. Before you choose, ask yourself:

- Do I understand what every line does?
- Is this person the right one to be asking for it?
- Would I be comfortable running it on every computer that trusts our certificate?

If any answer is no, choose **Reject this script** and say why. A reason is required: say what's wrong and what would fix it. The person who uploaded it sees your reason, your name and the time.

![The box that asks why you're rejecting a script](docs/documents/images/reject.png)

Approving lets this exact file be signed. The audit log records every decision, with its reason.

**No Approve button?** You can't approve your own script, even if you're an approver. The page tells you who can. Nobody can approve a blocked script. If nobody decides in time, the request closes and the author can upload it again.

### Get Office macros signed

Whoever runs your Brigalow server has to turn this on first. We've [tested signed files in Excel, Word and PowerPoint 2024](docs/proof/office-macros/README.md). Excel in Microsoft 365 Apps [worked too](docs/proof/microsoft-365-apps/README.md), but we haven't finished testing Word and PowerPoint there. Test your own version before you rely on it.

**1. Upload the file.** Save it as a type that allows macros, such as `.docm`, `.xlsm` or `.pptm`. Take out passwords and private information, because Brigalow keeps a copy of the whole file. Then add it on the **Scripts** page, the same way as a script.

**2. A reviewer reads the macros.** Brigalow can't run a macro safely to see what it does, so a person reads every one. The page points out the risky parts and lists every macro in the file:

![What the checks found in a workbook, with the macro and line for each, above a list of every macro in the file](docs/documents/images/macro-findings.png)

The code is underneath, with the line numbers Office's editor shows and the decision at the bottom of the screen:

![The code from each macro, with buttons to approve or reject these macros](docs/documents/images/macro-code.png)

**3. Download the signed file.** Use that copy, and [clear its download mark](#clear-the-download-mark) before you share it. The signature covers the macros and any forms, not the cells, text or pictures. Changing a macro removes it.

Dangerous macros are blocked, and nobody can override that. The [user guide](docs/documents/Brigalow-User-Guide.pdf) says how to fix one.

### Get programs and installers signed

Whoever runs your Brigalow server has to turn this on first. It takes `.exe`, `.dll`, `.ocx` and `.msi` files, up to 50 MB each.

**1. Get it ready.** Take it out of a `.zip` first. If a program goes inside an installer, get the program signed, build the installer with the signed copy, then get the installer signed too. Signing an installer doesn't sign the files inside it.

**2. Upload it, and say where it came from.** Add it on the **Scripts** page and fill in **Where did it come from?** Reviewers rely on the answer, so Brigalow won't accept the file without it.

![The upload form, with a box that asks where a program or installer came from](docs/documents/images/program-upload.png)

**3. A reviewer decides.** Nobody can read a finished program, and Brigalow can't run one, so a person approves every one. If that's you, check what the uploader says, then choose **download it to test** and try it on a spare computer.

![An installer waiting for a decision. The page says to check where it came from, and has a link to download it to test](docs/documents/images/program-review.png)

For an installer, the page also lists every command and script it runs, and the services, files and Windows settings it changes:

![Four findings for an installer, above the program and script it runs, the service it installs, the setting it changes and its three files](docs/documents/images/program-findings.png)

**4. Download the signed copy,** and clear its download mark before you share it.

**What it won't sign:** files that already have a signature (ask your IT team to trust that publisher instead), Windows drivers, archives such as `.zip`, and packages such as `.msix`. Dangerous installers are blocked, and nobody can override that. [How it works](docs/decisions/0007-programs.md)

#### Clear the download mark

Windows marks anything you download, and the mark goes with the file when you copy it to a shared folder. Until it's cleared, Windows 11 may stop a program even if it's signed, and Office opens files in Protected View. So before you share a signed program, installer or Office file, right-click it, choose **Properties**, tick **Unblock** and choose **OK**.

### Manage people and check the audit log

**Let someone in.** Ask them to open Brigalow and sign in once. They'll see a page saying they don't have access yet, and a number appears beside **Users** for you. Choose their name, tick their roles and select **Save access**.

![The Users page. One person is waiting for access. Others are listed with their roles and status](docs/documents/images/users.png)

| Role | What they can do |
| --- | --- |
| Submitter | Upload files and download the signed copies. You can limit them to certain file types |
| Approver | Read anything the checks can't clear, then approve or reject it. Never one they sent themselves |
| Auditor | Read everything, including the audit log. Change nothing |
| Project administrator | Create projects and signing policies |
| Administrator | Manage users and projects, and read the audit log |

**Can't untick a role?** It comes from a group in your sign-in service, such as Microsoft Entra ID. Their page lists those roles separately, with a padlock and a link to the group. Take them out of the group, then choose **Only sign them out**. Key custodians always come from a group, so nobody who manages users can give themselves the keys. You can't change your own access.

![Jo Nguyen's page. One role is managed in Microsoft Entra ID, with steps to take it away. The others have tick boxes](docs/documents/images/user.png)

**Remove someone.** Open their name and choose **Block**. It takes effect straight away, even if they're signed in.

**Delete old files.** Open **Retention** and choose how many days to keep signed files, and files that weren't signed. Nothing is deleted until you do. A change waits 24 hours, and the record of each file stays. A signed copy that builds still collect isn't deleted. [How it works](docs/decisions/0008-retention.md)

![The Retention page: deleting starts in a day, with how many files will go, and boxes for the number of days](docs/documents/images/retention.png)

**Look after keys and policies.** **Keys** shows each signing key and when its certificate ends. From 60 days before, a number appears next to **Keys** in the menu. **Policies** says which key signs and who has to approve. Only a key custodian can change a key, and disabling one asks first, because it can't be undone.

![The Keys page. One certificate ends in 9 days, and another renews itself](docs/documents/images/keys.png)

**See who did what.** Open **Audit log** and search for a person, file or ticket number. **Download for Excel** gives you a readable copy. **Download as evidence** gives you the exact entries, and `brig audit verify` shows whether any were changed or taken out of the middle. Compare the last entry with your SIEM's copy too. That shows that none are missing from the end, and that nobody rebuilt the whole log.

![The audit log, with a search box above entries that say who did what and when](docs/documents/images/audit-log.png)

### Make Windows run only signed scripts

Try this on a test computer first. It stops every unsigned script, including ones your team relies on today.

**1. Get two certificates from your Brigalow administrator:** your organisation's root certificate and the signing certificate.

**2. Trust them.** In PowerShell as administrator:

```powershell
Import-Certificate root.cer      -CertStoreLocation Cert:\LocalMachine\Root
Import-Certificate publisher.cer -CertStoreLocation Cert:\LocalMachine\TrustedPublisher
```

**3. Require signatures.**

```powershell
Set-ExecutionPolicy AllSigned -Scope LocalMachine
```

**4. Check it works.** Run a script you downloaded from Brigalow. Then change one character and run it again: Windows should refuse.

```powershell
Get-AuthenticodeSignature .\Get-LargeFiles.ps1   # Status should be Valid
.\Get-LargeFiles.ps1
```

![A signed script on Windows 11. Windows says its signature is valid, and it runs](docs/proof/group-policy/check-and-run.png)

![Windows refuses a script that changed after it was signed, and one that was never signed](docs/proof/group-policy/check-broken.png)

**5. Roll it out with Group Policy.** The certificates go under **Public Key Policies**. The setting is **Turn on Script Execution**, set to **Allow only signed scripts**. If anyone has PowerShell 7, [set that too](docs/proof/windows-11/README.md), because it ignores this one. [Pictures of each setting](docs/proof/group-policy/README.md)

**6. Add App Control for Business.** You need it for two reasons:

- **`AllSigned` stops mistakes, not attackers.** Set on the computer itself, as in step 3, it can be skipped with `-ExecutionPolicy Bypass`. Set by Group Policy, it can't. Either way, text piped into PowerShell still runs. With App Control on, that text runs restricted.
- **Windows doesn't check a program's signature by itself.** Without App Control, unsigned programs run, and so does a signed one that's been altered. With it on, both are blocked, and so are unsigned or altered installers.

See [what we tested](docs/proof/windows-lab/README.md#on-windows) and [how we made the policy](docs/proof/app-control/README.md). Run a real one in audit mode first.

If signed files are on a file server, turn on the Group Policy setting **Intranet Sites: Include all network paths (UNCs)**. Without it, Windows warns about every program there and doesn't show who signed it.

To undo steps 2 and 3 on a test computer, run `Set-ExecutionPolicy RemoteSigned -Scope LocalMachine` and delete the two certificates in `certlm.msc`.

## Proof

### On real Windows computers

On 24 December 2026 we built a small Windows network with five computers and five made-up accounts. We used those accounts ourselves, mostly with scripts, to upload, review, sign, share and run files through the test site, which signs with an HSM key. Nobody outside the project took part. [Everything that happened, with pictures](docs/proof/windows-lab/README.md)

| | Signed | Unsigned or altered |
| --- | --- | --- |
| Scripts, with `AllSigned` set by Group Policy | Ran | Refused |
| Programs, with App Control on | Ran | Blocked |
| Programs, without App Control | Ran | **Ran** |
| Installers, with App Control on | Installed | Refused |
| [Macros in Office 2024](docs/proof/office-macros/README.md), with its strictest settings | Ran | Didn't run |
| [Excel in Microsoft 365 Apps](docs/proof/microsoft-365-apps/README.md) on Windows 11, with the same settings | Ran | Didn't run |
| [Installed add-ins](docs/proof/microsoft-365-apps/README.md#installed-add-ins-need-one-more-policy) in Excel and PowerPoint, with the same settings | Ran | **Ran**, until we set one more policy |

![Windows asks an administrator whether to install a signed installer, and names the publisher and the file](docs/proof/windows-lab/installer-prompt.png)

### On Windows 11 and PowerShell 7

Signed files worked on Windows 11 too. Three things are different, and [the test](docs/proof/windows-11/README.md) shows each one:

- **PowerShell 7 ignores the Windows PowerShell setting.** It ran unsigned scripts until we set its own.
- **PowerShell 7.7.1 refuses signed scripts** for ordinary users, which looks like a fault in that version. Use 7.6.
- **Windows 11 can stop a downloaded program even if it's signed,** until you [clear the download mark](#clear-the-download-mark).

### Downloading, saving and changing signed files

We did the things people do with signed files on Windows 11, and [this is what happened](docs/proof/downloads-and-changes/README.md):

- **No script whose code had changed would run.** We tried adding, moving and removing parts of it.
- **Saving a signed script in Notepad or Visual Studio Code can break it, even with nothing changed.** That happens to scripts with Mac or Linux line endings. Brigalow tells you when you upload one. Save it with Windows line endings (CRLF), then upload it again.
- **Git can break signed files too.** Add `*.ps1 -text`, `*.psm1 -text`, `*.psd1 -text` and `*.ps1xml -text` to `.gitattributes`.
- **Edge asks before it keeps a script, program or installer,** even a signed one. Choose **Keep**.

### In Azure

| What we tested | Evidence |
| --- | --- |
| Scripts and a normal file signed with a Key Vault HSM key, and checked with OpenSSL, `osslsigncode` and Windows. A digest sent straight to the script key was refused | [Signing in Australia East](docs/proof/azure-australia-east/README.md) |
| A script signed by Azure Artifact Signing, where Microsoft holds the key. It doesn't suit computers that rely on `AllSigned`, because the certificate changes every day | [Artifact Signing](docs/proof/azure-artifact-signing/README.md) |
| What App Control adds to `AllSigned`, and how to build the policy | [App Control](docs/proof/app-control/README.md) |
| GitHub Actions pipelines sending scripts to the test site and downloading signed copies, with a token and with no password. Another branch and another workflow were refused, and the audit log says why | [Real pipelines](docs/proof/pipeline/README.md) |
| The same from a real GitLab server, with no password. Another branch, a merge request and a tag were refused | [GitLab](docs/proof/gitlab/README.md) |
| A real Azure DevOps pipeline getting every script in a repository signed, with no password. It never sent the same version twice, and another branch was refused | [Azure DevOps](docs/proof/azure-devops/README.md) |
| The ready-made GitHub workflow on Linux and Windows, with a stand-in for Brigalow | [GitHub workflow](docs/proof/github-workflow/README.md) |
| The first daily check of 304 signed files. It found the one script that now needs a reviewer | [Checking signed files again](docs/proof/checking-again/README.md) |
| The audit log reaching Microsoft Sentinel with no gaps, a changed copy being refused, restoring the database, the closed password vault, and email | [Running it day to day](docs/proof/operations/README.md) |

There are also more than 300 automated tests. GitHub's computers run them before a change reaches `main`, against a real database and local stand-ins for the HSM and sign-in service. The [acceptance tests](docs/acceptance-tests.md) say what each one proves.

### What this doesn't show

- **Word and PowerPoint presentations in Microsoft 365 Apps.** We had no licence, so [only part of the test](docs/proof/microsoft-365-apps/README.md) could be done. Excel worked.
- **32-bit or older Office.**
- **App Control sent by Group Policy or Intune.** We loaded the policy on each computer.
- **Heavy use, or other makers' software on Windows.**
- **Public trust.** Our certificates are private, so they're trusted only on computers where you install them.

## Why

Signing keys still end up on build agents and laptops. Commercial signing platforms fix that, but the only open-source signing server with a long history (SignServer Community Edition) dropped HSM support in 7.7.1 and is labelled non-production. Brigalow aims to be an HSM-first option you can run yourself.

## Capabilities

**Keys and signing**
- Private keys stay in an HSM, through PKCS#11 or Azure Key Vault Premium, and can't be exported. Software keys work only in lab mode.
- The portal's key signs only files that went through the portal's checks.
- Optional signing with Azure Artifact Signing. See [when not to use it](docs/script-portal.md#artifact-signing-and-allsigned).
- Raw signatures, detached CMS and Windows Authenticode, with RFC 3161 timestamps.
- A PKCS#11 module, so `osslsigncode`, `jsign`, `cosign` and GPG work unchanged.

**Checks and decisions**
- Malware scan, code rules, [threat lists](docs/guides/threat-lists.md), and a sealed sandbox for scripts. Findings link to MITRE ATT&CK.
- An optional second sandbox that [tries scripts on Windows](docs/decisions/0016-windows-sandbox.md), and shows reviewers every command they ran.
- Approvals by one or more people, never the author. One "no" rejects, and it needs a reason.
- Separate policies for tests and releases, release windows with a limit on signatures, and outside checks that must pass first.

**People and records**
- Sign-in with OpenID Connect, such as Microsoft Entra ID. Build systems use short-lived identity tokens, matched to the repository, branch and workflow.
- Old files deleted after a period you choose, with the record kept.
- Roles, file types and blocking, managed in the browser. Emails when something needs someone, with reminders.
- An audit log you can search, download and check offline, sent to Splunk, Microsoft Sentinel, or anything that accepts syslog or HTTPS.
- On Azure, every password is in a Key Vault that's closed to the internet. [How it's protected](deploy/azure/README.md#where-the-secrets-are)

## What it won't do

- **Say a file is safe.** A signature means the checks or a named person accepted this exact file, and nobody has changed it since.
- **Make a signature publicly trusted.** Windows SmartScreen, macOS Gatekeeper and similar need a certificate from a public CA, after it checks who you are. Brigalow can put policy, approvals and an audit log in front of that key, but the trust comes from the CA. Its own optional private CA works only on computers you set up.

See [the product scope](docs/product/scope.md).

## Docs

| Doc | What's in it |
| --- | --- |
| [docs/script-portal.md](docs/script-portal.md) | The portal: uploads, checks, review, setup and limits |
| [docs/proof/](docs/proof) | Everything we've tested by hand, with results you can check |
| [ROADMAP.md](ROADMAP.md) | What's done, what isn't and what's next |
| [docs/product/scope.md](docs/product/scope.md) | Who it's for, trust tiers, scope and non-goals |
| [docs/architecture.md](docs/architecture.md) | Components, request lifecycle, audit chain, identity, tenancy |
| [docs/threat-model.md](docs/threat-model.md) | Assets, boundaries, threats, controls |
| [docs/acceptance-tests.md](docs/acceptance-tests.md) | What the automated tests prove, and where each one lives |
| [docs/decisions/](docs/decisions) | Why it works the way it does, including [macros](docs/decisions/0006-office-macros.md) and [programs](docs/decisions/0007-programs.md) |
| [deploy/azure/](deploy/azure/README.md) | Azure deployment in Australian regions, with optional Artifact Signing overseas |
| [Assurance folder](docs/assurance/README.md) | For whoever assesses Brigalow: an ISM mapping, a hardening guide, who is responsible for what, every connection, the cryptography it uses, audit events, how to check a release, and known limits |
| [ASD Essentials](docs/compliance/asd-essentials.md) and [Essential Eight](docs/compliance/essential-eight.md) | What Brigalow helps with, and what it doesn't |
| [Run a pilot](docs/guides/pilot.md) | Six weeks with a few people and computers, 14 tests, and how to decide |
| [Accessibility](docs/assurance/accessibility.md) | How Brigalow does against each criterion of WCAG 2.2, and what nobody has checked |
| [docs/research/](docs/research/README.md) | How ten commercial signing products compare |
| [design.md](design.md) | How the web app looks: type, colour and layout rules |

More for operators and developers: [private CA](docs/private-ca.md), [provenance format](docs/attestation-v1.md), [CSC mock](docs/integrations/csc-mock.md), [HSM key attestation](docs/integrations/hsm-ca-attestation.md).

## Build

You need stable Rust 1.94 or later, OpenSSL and Python 3. The full suite also needs Docker Compose.

```bash
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace
# The full suite. Name your own local Docker context.
scripts/e2e.sh --context orbstack
```

The full suite makes a throwaway database, HSM, sign-in service and timestamp service with new passwords and keys, runs everything against them, then removes them. It doesn't contact a CA or a real signing service. GitHub's computers run all of this before a change reaches `main`. See [local development](docs/development.md).

To check an audit log you've downloaded:

```bash
cargo run -p brig -- audit verify brigalow-audit.jsonl
```

This shows whether entries were changed or removed from the middle. With a PKCS#11 HSM you can also [sign checkpoints](docs/operations.md#signed-audit-checkpoints), which show whether any are missing from the end. Neither the file by itself nor this command shows that the whole log was rebuilt. Compare the last entry with your SIEM's copy for that.

## Licence

Apache-2.0. See [LICENSE](LICENSE) and [docs/decisions/0001-licence.md](docs/decisions/0001-licence.md).

Product names mentioned in the research belong to their owners. Brigalow contains no code, UI or text from those products.
