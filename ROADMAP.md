# Roadmap

What's done, what isn't, and what comes next. Checked against the code and tests on 25 December 2026. Test IDs refer to the [acceptance tests](docs/acceptance-tests.md).

Two rules for everything here: security controls ship with the feature they protect, and nothing is done until its tests are automated and pass.

## Where things stand

- **Every phase below is built,** apart from the parts listed under [Not done](#not-done).
- **The portal works from start to finish** on a test site in Azure, and its files have been [tested on Windows](docs/proof/windows-lab/README.md). There's no production deployment.
- **GitHub's computers run the full test suite before a change reaches `main`,** in about 16 minutes. It was off from 13 to 24 December 2026. You can run it on your own computer too, with `scripts/e2e.sh`.

## The original phases

| Phase | What it added | Tests | Status |
| --- | --- | --- | --- |
| 0. Foundations | Configuration, health checks, Postgres and migrations, separate organisations, the audit chain | AT-OPS-01, AT-AUD-01, AT-TEN-01 | Done |
| 1. Identity and access | OpenID Connect sign-in, sessions, roles, API tokens, build system identity | AT-ID-01 to 03, AT-WEB-01, AT-TEN-01 | Done |
| 2. Keys and certificates | PKCS#11 and lab key backends, certificate requests and imports, trust tiers | AT-KEY-01 to 03, AT-CERT-01 and 02 | Done |
| 3. Signing and policy | Projects, policies, the digest signing API, `brig sign`, detached CMS, timestamps | AT-POL-01 to 03, AT-SIGN-01 to 03 | Done |
| 4. Approvals and release windows | Approval by several people, expiry, release windows with a limit on signatures, webhooks | AT-APR-01 to 03, AT-REL-01 and 02 | Done |
| 5. Gates and provenance | Signed outside checks, an example rebuild check, in-toto and SLSA provenance | AT-GATE-01 and 02, AT-ATT-01 | Done |
| 6. Client integrations | PKCS#11 module, GitHub Action, tested recipes for `osslsigncode`, `jsign`, `cosign`, GPG and OpenSSL | AT-INT-01 | Done, on Linux |
| 7. Private CA | Optional internal CA, 72-hour certificates, revocation by day | AT-CA-01 and 02 | Done |
| 8. Hardening and operations | Rate limits, signed audit checkpoints, fuzzing, restore drill, Helm chart, lab release bundle with a software bill of materials, review checklist | AT-AUD-02, AT-OPS-02 to 05 | Done, apart from an outside security review and releases you can download and check |
| 9. Outside signing services | A mock of the Cloud Signature Consortium API, a guide to HSM key attestation, an evaluation of Azure Artifact Signing | AT-PUB-01 | Done with a mock only. Artifact Signing was then built for real |

## Built since then

None of this was in the original phases.

| What | Tests | Tried for real |
| --- | --- | --- |
| **Script portal:** upload, malware scan, code rules, sandbox, automatic signing of harmless scripts, reviews with reasons, search, and use from a pipeline | AT-SCR-01 to 09 | [Azure](docs/proof/azure-australia-east/README.md) and [Windows](docs/proof/windows-lab/README.md) |
| **Azure:** Key Vault HSM keys, deployment templates, and every password in a closed vault | Unit tests | [Azure](docs/proof/operations/README.md#passwords-and-the-vault) |
| **Azure Artifact Signing** | AT-AZS-01 | [Azure and Windows](docs/proof/azure-artifact-signing/README.md) |
| **Users page,** names, in-app help, and command-line sign-in | AT-USR-01, AT-HELP-01, AT-ID-04 and 05 | [Five test accounts](docs/proof/windows-lab/README.md#in-brigalow) |
| **Audit log page** and evidence download | AT-LOG-01 | [Azure](docs/proof/operations/README.md) |
| **SIEM:** Splunk, Microsoft Sentinel, syslog and HTTPS | AT-SIEM-01 | Sentinel only. The rest were tested against a local stand-in |
| **Email** and reminders through Microsoft Graph | AT-MAIL-01 and 02 | [One mailbox](docs/proof/operations/README.md#email-from-another-tenant) |
| **Threat lists** by TAXII 2.1, and MITRE ATT&CK | AT-INTEL-01 | MITRE's server only |
| **Office macros** | AT-MAC-01 to 04 | [Office 2024](docs/proof/office-macros/README.md), and [Excel in Microsoft 365 Apps](docs/proof/microsoft-365-apps/README.md) |
| **Programs and installers** | AT-PRG-01 to 04 | [Windows Server 2025](docs/proof/windows-lab/README.md) and [Windows 11](docs/proof/windows-11/README.md) |
| **Deleting old files** after a period an administrator chooses, apart from ones on hold | AT-RET-01 to 04 | Switched on in Azure on 24 December 2026. No file is old enough yet |
| **Pages for keys, certificates, policies and release windows** | AT-KEY-04 | Azure |
| **GitLab pipelines** signing in without a password | AT-ID-06 | [A real GitLab server](docs/proof/gitlab/README.md) |
| **Azure DevOps pipelines** that sign a whole repository, with no password | AT-ID-07 and AT-SCR-21 | [A real organisation](docs/proof/azure-devops/README.md) |
| **A ready-made GitHub workflow** that signs a whole repository | AT-SCR-21 | [GitHub's own computers](docs/proof/github-workflow/README.md), with a stand-in for Brigalow |
| **Webhooks** for every step of a request, not just approvals | AT-APR-05 | A local stand-in only |
| **`brig verify`**, which checks a signed file without Windows | AT-VER-02 | Files signed on the test site |
| **Signing report** for a folder or file share, which sorts unsigned files into batches | A Windows test on every change | [Windows 11](docs/proof/signing-report/README.md) |
| **Sending a folder without a browser,** from PowerShell or a pipeline | AT-FLD-07 and AT-FLD-08 | [Azure and Windows 11](docs/proof/folders/README.md#with-powershell-on-windows) |
| **Formatting files** (`.ps1xml`), so a whole module works with `AllSigned` | AT-SCR-20 | [Windows Server 2025](docs/proof/formatting-files/README.md) |
| **Signing from Visual Studio Code,** with what was found underlined in the script | AT-FLD-09 | [Windows Server 2025 and Azure](docs/proof/vs-code/README.md) |
| **Checks that survive a restart,** and a new container when Azure gives a file a bad one | AT-SCR-14 and AT-SCR-15 | [Azure](docs/proof/folders/README.md#restarting-in-the-middle) |
| **Replacing the signing key** without anyone having to stop | AT-KEY-05 | [Azure](docs/proof/key-change/README.md) |
| **What changed since a file was last signed,** for reviewers | AT-SCR-16 | Not yet |
| **Plain PowerShell only** for scripts signed without a person | AT-SCR-13, AT-SCR-18 and AT-SCR-19 | Not yet |
| **Choosing what's signed without a person:** nothing, plain scripts, or everyday Windows reports too | AT-SCR-17, against real Windows Server commands | Not yet |
| **Trying scripts on Windows,** so fewer need a reviewer and reviewers see what they ran | AT-WIN-01 and AT-WIN-02 | [Azure](docs/proof/windows-sandbox/README.md) |
| **Signed files:** every one, who approved it, and what's happened to it since, with a spreadsheet | AT-REG-01 | Not yet |
| **Checking signed files again** each day, with the newest rules and list of malware | AT-AGN-01 | [Azure](docs/proof/checking-again/README.md) |
| **Stopping one signed file,** in Brigalow and on computers with App Control | AT-AGN-03 | [Windows Server 2025 and Azure](docs/proof/block-list/README.md) |
| **Audit checkpoints** with a key in Azure Key Vault | Unit tests | Not yet |

We also wrote the [PDF and Word documents](docs/documents/README.md), pages for [Confluence](docs/confluence/README.md), and notes on [ASD Essentials](docs/compliance/asd-essentials.md) and the [Essential Eight](docs/compliance/essential-eight.md).

## Not done

| Gap | What it means for now |
| --- | --- |
| No outside company has tested the security | Arrange your own test before you rely on it. [The checklist](docs/security-review-checklist.md) is a place to start |
| Nobody who relies on a screen reader has tried it | Every page passes automatic checks on every change, but those miss things. Try it with the people who'll use it. [What we've checked](docs/compliance/accessibility.md) |
| One server only | Upgrades interrupt people for a moment |
| The recommended Azure production design has never been deployed | The templates have options for it since 1.118, and we've only installed the test design |
| Not tested: Word and PowerPoint presentations in Microsoft 365 Apps, 32-bit or older Office, App Control sent by Group Policy or Intune, a vendor's PKCS#11 HSM, a real Kubernetes cluster, heavy use | Test with what you use |

## What comes next

First, in this order:

1. Finish [testing macros in Microsoft 365 Apps](docs/proof/microsoft-365-apps/README.md). Excel works. Word, presentations, and editing or downloading a signed file need a computer with a licence.
2. A ServiceNow app.

Also planned, in no order:

- A faster sandbox, for backlogs of many thousands of files. Azure's containers allow about 300 checks an hour.
- More file types: `.msix`, `.appx`, `.cab` and `.msp` ([decision 0007](docs/decisions/0007-programs.md)), and signing the files inside a package.
- Keys in other clouds, such as AWS KMS. There's a first version on a branch that still needs work.
- A signed software bill of materials for what people sign. The same goes for this.
- Remote signing with a real CA service. It needs an outside account, and the project owner's explicit approval first.
- More than one server at a time.
- Builds of Brigalow that anyone can reproduce and compare.
