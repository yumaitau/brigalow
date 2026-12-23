# Brigalow

Open-source, self-hosted signing for software and scripts. Keys stay in an HSM, policy decides who can sign, and every step goes into a tamper-evident record.

- **Build systems** send a digest. Brigalow checks who is asking and whether policy allows it, then has the HSM sign it.
- **People** upload a PowerShell script in the browser. Brigalow scans it, runs it in a sealed sandbox, and signs it if the checks find nothing risky. Anything doubtful goes to a reviewer. It can also sign the [macros in Word, Excel and PowerPoint files](docs/script-portal.md#office-files-with-macros). That's new, off by default and still to be proven in desktop Office. See [the script portal](docs/script-portal.md).

![The Brigalow overview: counts of scripts waiting, signed and blocked, above a table of recent uploads](docs/documents/images/overview.png)

> **Status: implementation spans Phases 0–9; phase issues track local and hosted acceptance gates.** Implemented: OIDC/RBAC, tenant isolation, HSM/lab key custody, digest signing and CMS/timestamps, approvals, release windows, gates, provenance, native-tool integrations, optional private CA, rate limits, signed audit checkpoints and recovery drills. Phase 9 adds a local CSC mock only. See [phase issues](https://github.com/yumaitau/brigalow/issues) for the authoritative completion evidence. This remains development software. A test deployment runs in Azure Australia East; there is no production deployment or public CA integration.

## Get started

- **Try one signature locally.** Run the disposable lab from a checkout. It signs a fixture through the real CLI, then checks the signature, detached CMS and timestamp with OpenSSL. [First-signature guide](docs/getting-started.md)
- **Connect a build.** Use a scoped identity, select a test policy and verify the output on the build machine. [First client request](docs/getting-started.md#sign-your-own-artifact) · [GitHub Actions](docs/integrations/github-actions.md)
- **Evaluate a deployment.** Start with the single-instance reference, trace each trust boundary to its tests, and rehearse recovery with your own provider. [Production setup](deploy/production/README.md) · [Threat map](docs/threat-model.md#operator-threat-map) · [Operations](docs/operations.md)

## Documents

Branded PDF and Word copies to read, share or adapt. [See all eight](docs/documents/README.md).

- [How script signing works](docs/documents/Brigalow-How-Script-Signing-Works.pdf), in plain language, with words you can use to explain it
- [User guide](docs/documents/Brigalow-User-Guide.pdf), [administrator guide](docs/documents/Brigalow-Administrator-Guide.pdf) and [19 operating procedures](docs/documents/Brigalow-Standard-Operating-Procedures.pdf)
- [Azure deployment guide](docs/documents/Brigalow-Azure-Deployment-Guide.pdf), [solution design](docs/documents/Brigalow-Solution-Design.pdf) and [security](docs/documents/Brigalow-Security.pdf)

## Guides

- [Get a script signed](#get-a-script-signed), for anyone who writes PowerShell
- [Review a script](#review-a-script), for approvers
- [Get Office macros signed](#get-office-macros-signed), for anyone with macros in Word, Excel or PowerPoint, and the people who review them
- [Make Windows run only signed scripts](#make-windows-run-only-signed-scripts), for the people who manage your PCs
- [Manage people and check the audit log](#manage-people-and-check-the-audit-log), for administrators and auditors
- [Send the audit log to your SIEM](docs/guides/siem.md), [send email](docs/guides/email.md), [check scripts against threat lists](docs/guides/threat-lists.md) and [set up Brigalow in Azure](docs/guides/azure-setup.md), for the people who run it

The same guides are inside Brigalow. Choose **Help** at the top of any page to see the ones for your role.

![A guide inside Brigalow: numbered steps for getting a script signed, using the names of the real buttons](docs/images/help.png)

The pictures use sample data. Sam writes scripts and Alex reviews them.

### Get a script signed

**1. Sign in.** Open your Brigalow address and sign in with your normal work account. If you're already signed in to it, you go straight to your overview.

Links to a script or an approval work the same way: you sign in if you need to, then land on that page.

In the wrong account? Choose **Sign out**, then **Use a different account**.

![The signed-out page, with buttons to sign in or use a different account](docs/images/signed-out.png)

**2. Upload your script.** Choose **Scripts** in the sidebar. Drag your files onto the box, or choose them, then select **Check and sign**. You can upload up to 20 `.ps1`, `.psm1` or `.psd1` files at once, 20 MB each. If your team uses tickets, add the ticket or change number so people can search for it later.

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

This one was blocked by the automatic checks, which nobody can override. It tells you which line is the problem:

![A blocked script. The first finding says it downloads code and runs it, on line 2, and that this stops signing](docs/documents/images/blocked.png)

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

**1. Open Approvals.** A number in the sidebar shows how many are waiting for you. Choose **Review** beside one.

![The Approvals page. One script is waiting for you, with a Review button. Two others are waiting for someone else, with the reason](docs/documents/images/approvals.png)

The second list shows requests you can't approve, why, and who can.

**2. Read the evidence, top to bottom.** Check who uploaded it, what the checks found, and the full source. Select a line number to jump to that line.

![A script waiting for review: the uploader's name, one finding on line 3, the full source, then Approve and Reject buttons](docs/documents/images/review.png)

**3. Decide.** **Approve this script** and **Reject this script** stay at the bottom of the screen while you read. Before you choose, ask yourself:

- Do I understand what every line does?
- Is this person the right one to be asking for it?
- Would I be comfortable running it on every computer that trusts our certificate?

If any answer is no, choose **Reject this script** and say why. A reason is required: say what's wrong and what would fix it. The person who uploaded it sees your reason, your name and the time.

![The box that asks why you're rejecting a script](docs/images/reject.png)

Approving lets this exact file be signed. The audit log records every decision, with its reason.

**Looking for a past decision?** Recent ones are at the bottom of **Approvals**. For older ones, open **Scripts** and search for the file name or ticket number.

**No Approve button?** You can't approve your own script, even if you're an approver. The page tells you who can. Nobody can approve a blocked script. If nobody decides in time, the request closes and the author can upload it again.

### Get Office macros signed

Whoever runs your Brigalow server has to turn this on first. **Test it with your own version of Office before you rely on it:** we haven't yet opened a signed file in desktop Office. [What's still to prove](docs/decisions/0006-office-macros.md#still-to-prove).

**1. Upload the file.** Save it as a type that allows macros, such as `.docm`, `.xlsm` or `.pptm`. Take out passwords and private information, because Brigalow keeps a copy of the whole file. Then add it on the **Scripts** page, the same way as a script.

**2. A reviewer reads the macros.** Brigalow can't run a macro safely to see what it does, so a person reads every one. The page points out the risky parts and lists every macro in the file:

![What the checks found in a workbook, with the macro and line for each, above a list of every macro in the file](docs/documents/images/macro-findings.png)

The code is underneath, with the line numbers Office's editor shows and the decision at the bottom of the screen:

![The code from each macro, with buttons to approve or reject these macros](docs/documents/images/macro-code.png)

**3. Download the signed file.** Use that copy. The signature covers the macros and any forms, not the cells, text or pictures. Changing a macro removes it.

Dangerous macros are blocked, and nobody can override that. The [user guide](docs/documents/Brigalow-User-Guide.pdf) says how to fix one.

### Manage people and check the audit log

**Let someone in.** Ask them to open Brigalow and sign in once. They'll see a page saying they don't have access yet, and a number appears beside **Users** for you. Choose **Give access**, tick their roles and select **Save access**.

![The Users page. One person is waiting for access. Five others are listed with their roles and status](docs/documents/images/users.png)

| Role | What they can do |
| --- | --- |
| Submitter | Upload scripts and download the signed copies. You can limit them to certain file types |
| Approver | Read risky scripts, then approve or reject them. Never their own |
| Auditor | Read everything, including the audit log. Change nothing |
| Project administrator | Create projects and signing policies |
| Administrator | Manage users and projects, and read the audit log |

**Can't untick a role?** It comes from a group in your sign-in service, such as Microsoft Entra ID. Their page lists those roles separately, with a padlock and a link to the group. Take them out of the group, then choose **Only sign them out**. Key custodians always come from a group, so nobody who manages users can give themselves the keys. You can't change your own access.

![Jo Nguyen's page. One role is managed in Microsoft Entra ID, with steps to take it away. The others have tick boxes](docs/documents/images/user.png)

**Remove someone.** Open their name and choose **Block**. It takes effect straight away, even if they're signed in.

**See who did what.** Open **Audit log** and search for a person, script or ticket number. **Download for Excel** gives you a readable copy. **Download as evidence** gives you the exact entries, and `brig audit verify` shows whether any were changed or taken out of the middle.

![The audit log, with a search box above entries that say who did what and when](docs/documents/images/audit-log.png)

### Make Windows run only signed scripts

Try this on a test computer first. It stops every unsigned script, including ones your team relies on today.

**1. Get two certificates from your Brigalow administrator:** your organisation's root certificate and the script signing certificate.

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

**5. Roll it out.** Use Group Policy or Intune to do the same on every computer. In Group Policy, the certificates go under **Public Key Policies**, and the setting is **Turn on Script Execution**, set to **Allow only signed scripts**.

`AllSigned` stops mistakes, not attackers: in our tests, one extra option on the command line got past it. Add App Control for Business to close that gap. [See what we tested and how](docs/proof/app-control/README.md).

To undo it on a test computer, run `Set-ExecutionPolicy RemoteSigned -Scope LocalMachine` and delete the two certificates in `certlm.msc`.

### Set up Brigalow in Azure

[The Azure guide](docs/guides/azure-setup.md) goes from an empty subscription to a working portal: creating the resources, connecting Microsoft Entra ID, getting a certificate for the signing key, and choosing who approves what.

## Why

Signing keys still end up on build agents and laptops. Commercial signing platforms fix that, but the only open-source signing server with a long history (SignServer Community Edition) dropped HSM support in 7.7.1 and is labelled non-production. Brigalow aims to be a production-intended, HSM-first option you can run yourself, including air-gapped.

## Capabilities

- Keep private keys in an HSM, through PKCS#11 or Azure Key Vault Premium. Software keys are lab-only. No export.
- On Azure, keep every password in a Key Vault that's closed to the internet. Everything else signs in with a managed identity. [How it's protected](deploy/azure/README.md#where-the-secrets-are).
- Optionally sign with Azure Artifact Signing, where Microsoft holds the key and renews the certificate. See [the proof](docs/proof/azure-artifact-signing/README.md) and [when not to use it](docs/script-portal.md#artifact-signing-and-allsigned).
- Accept digests only; artifacts stay on the build machine. The script portal is the one opt-in exception.
- Check, sandbox and sign PowerShell scripts uploaded in the browser or by API. The portal's key can't sign anything that skipped the checks.
- Authenticate humans with OIDC and CI jobs with OIDC workload tokens, matched against rules (repo, branch, workflow, environment). People can also sign in with the Azure CLI if you turn that on.
- Enforce signing policies with a test or release purpose, async k-of-n approvals where one deny rejects, release windows with signature caps, and fail-closed pre-sign gates.
- Produce raw signatures and detached CMS with RFC 3161 timestamps; a PKCS#11 module so existing tools (osslsigncode, jsign, cosign, GPG) work unchanged.
- Tell people why a script wasn't signed, who decided, when, and what to do next.
- Manage users in the browser: roles, file types, blocking people and signing them out.
- Record every step in a hash-chained audit log you can read, search, download and verify offline. Send it to Splunk, Microsoft Sentinel, or anything that accepts syslog or HTTPS.

## Proof: signing in Azure

On 23 December 2026 a test deployment in Azure Australia East signed real PowerShell scripts and a normal file, using keys held in an Azure Key Vault HSM.

![The Brigalow script portal showing three signed scripts, one waiting for review and one blocked](docs/proof/azure-australia-east/portal-results.png)

This picture was taken on the day, before the app was redesigned.

| Uploaded | Result |
| --- | --- |
| Three harmless scripts (ASCII, UTF-8 with BOM, UTF-16) | Scanned, run in the sandbox and signed automatically, in one to two minutes each |
| A script that restarts a service | Held for a reviewer. The author tried to approve it and was refused. A second person approved it and it was signed |
| A script that downloads code and runs it | Blocked ([what the author sees](docs/proof/azure-australia-east/portal-blocked.png)) |
| A normal file, through `brig sign` | Signed. OpenSSL and Windows both verify it |
| A digest sent straight to the script key, skipping the checks | Refused |

We then ran the first three scripts in a Windows Server 2022 container with Windows PowerShell 5.1 and the execution policy set to `AllSigned`:

| File | Windows says | Did it run? |
| --- | --- | --- |
| Signed scripts, publisher trusted | `Valid` | Yes, all three |
| Signed scripts, before trusting the publisher | `UnknownError` (untrusted root) | No |
| Signed script with one character changed | `HashMismatch` | No |
| The same script, unsigned | `NotSigned` | No |

The signed files, certificates and raw results are in [docs/proof/azure-australia-east](docs/proof/azure-australia-east/README.md), with commands to check them yourself.

The approved script and one automatic one also carry a timestamp, so their signatures outlive the certificate. An independent tool, `osslsigncode`, verifies both.

### Signing with Azure Artifact Signing

The same portal also signed a script with a real Azure Artifact Signing profile in Japan East, the closest region that offers it. `osslsigncode` verifies it. On Windows it is `Valid` and runs once the root and publisher certificate are trusted; altered and unsigned copies don't run. Because Microsoft replaces the certificate daily, it doesn't suit computers that rely on PowerShell's `AllSigned` policy. The file and results are in [docs/proof/azure-artifact-signing](docs/proof/azure-artifact-signing/README.md).

### Enforcing it with App Control

On Windows Server 2025, `AllSigned` alone could be sidestepped with `-ExecutionPolicy Bypass`. With App Control for Business added, scripts signed by Brigalow ran normally, sidestepped ones ran restricted, and an unsigned program didn't run. Results and policy steps are in [docs/proof/app-control](docs/proof/app-control/README.md).

### Running it day to day

Every audit entry reached a real Azure log table that Microsoft Sentinel can read, with no gaps or repeats. A copy of the log with one word changed was refused. [See what we checked](docs/proof/operations/README.md).

### What this doesn't show

Public trust: both signers use private certificates that you have to install. The HSM examples come from a test CA with no revocation list, so software that insists on checking revocation will reject them. Ordinary files have been signed only with the HSM key, not with Artifact Signing.

## What it won't do

Brigalow's optional private CA supports self-hosted trust. Brigalow cannot act as a public CA or make a signature publicly trusted. Public trust (Windows SmartScreen, macOS Gatekeeper and similar) needs a certificate from a public CA after identity validation, usually with a fee and certified key hardware. Brigalow can put policy, approvals and audit in front of such a key, but the trust comes from the CA. See [docs/product/scope.md](docs/product/scope.md).

## Docs

| Doc | What's in it |
| --- | --- |
| [docs/research/](docs/research/README.md) | Research on ten commercial signing products, with an evidence register and comparison |
| [docs/product/scope.md](docs/product/scope.md) | Who it's for, trust tiers, scope and non-goals |
| [design.md](design.md) | How the web app looks: type, colour and layout rules |
| [docs/architecture.md](docs/architecture.md) | Components, request lifecycle, audit chain, identity, tenancy |
| [docs/guides/siem.md](docs/guides/siem.md) | Splunk, Microsoft Sentinel, syslog and HTTPS |
| [docs/confluence](docs/confluence) | The same documents as pages to import into Confluence, with pictures |
| [docs/guides/email.md](docs/guides/email.md) | Email from Microsoft 365: reviews, reminders and warnings |
| [docs/guides/threat-lists.md](docs/guides/threat-lists.md) | TAXII 2.1 threat feeds, for files, domains, addresses and links |
| [docs/compliance/asd-essentials.md](docs/compliance/asd-essentials.md) | What helps with ASD Essentials, which replaced the Essential Eight, and what doesn't |
| [docs/compliance/essential-eight.md](docs/compliance/essential-eight.md) | The same for the Essential Eight, if you still report on it |
| [docs/script-portal.md](docs/script-portal.md) | PowerShell upload, checks, review, setup and limits |
| [docs/research/macrosine.md](docs/research/macrosine.md) | How Brigalow compares with Macrosine, and what to build next |
| [deploy/azure/](deploy/azure/README.md) | Azure deployment in Australian regions, with optional Artifact Signing overseas |
| [docs/threat-model.md](docs/threat-model.md) | Assets, boundaries, threats, controls |
| [docs/acceptance-tests.md](docs/acceptance-tests.md) | Executable acceptance tests per phase |
| [ROADMAP.md](ROADMAP.md) | Phased plan |
| [docs/decisions/](docs/decisions) | Licence, stack, trust tier decisions |

## Build

Requires stable Rust (CI uses the current stable release), OpenSSL, Python 3 and Docker Compose for integration tests.

```bash
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace
# Use your explicitly selected local Docker context (e.g. orbstack on macOS).
scripts/e2e.sh --context orbstack
```

The end-to-end harness creates disposable Postgres and SoftHSM2 containers, generates passwords and TLS keys at runtime, runs acceptance tests, starts the server, checks health and secret redaction, then removes its containers, image, network and temporary files. It does not enrol with a CA or contact a signing service. See [local development](docs/development.md) for configuration and database setup.

Verify a single-organisation audit export offline:

```bash
cargo run -p brig -- audit verify export.jsonl
```

This checks chain integrity. Add `--checkpoint checkpoint.json --public-key trusted.der` to authenticate an exact exported prefix against an independently pinned audit key. Retain the latest signed head outside the signing host to detect rollback. See [operations](docs/operations.md).

Additional guides: [private CA](docs/private-ca.md), [native integrations](docs/integrations/pkcs11.md), [CSC mock](docs/integrations/csc-mock.md), [HSM CA attestation](docs/integrations/hsm-ca-attestation.md), [Azure evaluation](docs/integrations/azure-evaluation.md).

## Licence

Apache-2.0. See [LICENSE](LICENSE) and [docs/decisions/0001-licence.md](docs/decisions/0001-licence.md).

Product names mentioned in the research belong to their owners. Brigalow contains no code, UI or text from those products.
