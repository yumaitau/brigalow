# Macrosine compared with Brigalow

Reviewed 22 December 2026, and again on 23 December against its [features page](https://www.macrosine.com.au/features), from Macrosine's public website, brochure, case study and product screenshots. We have not used the product. Brigalow's side was updated on 25 December. "Not stated" means its public material doesn't say, not that the feature is missing.

## What it is

[Macrosine](https://www.macrosine.com.au/) is owned by Fujitsu and developed by its subsidiary oobe. People upload Office files with macros, or PowerShell scripts, to a web portal. It scans them, runs them in a sandbox, signs the safe ones and returns them. Fujitsu says it is the only provider that can deploy it. It sells mainly to Australian organisations working towards the Essential Eight.

Its [case study](https://docs.fujitsu/documents/apac-adauntingtaskofofficemacromanagementcasestudy/A-Daunting-Task-of-Office-Macro-Management-case-study-en-apac-20251217.pdf) describes a government agency with 900,000 files to assess. The lesson: the hard part is the backlog and the non-technical user, not the cryptography.

## Side by side

| | Macrosine | Brigalow |
| --- | --- | --- |
| PowerShell upload, scan, sandbox, sign, download | Yes | Yes |
| Office macros (VBA) | Yes | Yes, off by default. Checked, read by a person and signed. Tested in [Office 2024](../proof/office-macros/README.md) and [Excel in Microsoft 365 Apps](../proof/microsoft-365-apps/README.md) |
| Programs and installers (`.exe`, `.dll`, `.ocx`, `.msi`) | Not stated. Its features page names only macros and PowerShell scripts, with "a range of scripting files" | Yes, off by default. A person approves every one. [Tested on Windows Server 2025](../proof/windows-lab/README.md) |
| Sandbox | FortiSandbox or Trellix IVX, bought separately (shown in screenshots) | Built in; Linux only, so Windows-only behaviour goes to a reviewer |
| Everyday Windows reports | Not stated | Reviewed by a person, unless you choose to trust [40 commands that only read](../decisions/0010-without-review.md) |
| Risk levels | Clean, Low, Medium, High | Same levels, each with a plain reason and, where there is one, a line number |
| Risky result | An administrator can override the rating | Someone other than the author must approve. High risk can't be overridden |
| Finding what isn't signed | Not stated | [A report](../guides/signing-report.md) on any folder or file share, tested on Windows |
| Bulk upload | Yes, used at 900,000-file scale | [A whole folder](../decisions/0009-folders.md) of up to 1,000 files, with a report and the signed copies in one download. [A script](../guides/send-a-folder.md) sends folders of any size. The most we've sent at once is [120 files](../proof/folders/README.md#a-bigger-folder) |
| Signing key | "Public and private digital certificate support"; HSM use not stated | HSM only in production; keys can't be exported. Pages for keys, certificates that are ending, and policies |
| Stops the signing key being used on unscanned files | Not stated | Yes, enforced by key purpose |
| A list of everything signed, and what nobody read | Not stated | Yes, for any period or key, with a spreadsheet for assessors |
| Stopping one bad signed file without stopping the rest | Not stated | [Yes](../decisions/0012-stopping-one-file.md), with a block list for App Control |
| Signed files checked again when rules or malware lists change | Not stated | [Every day](../decisions/0011-checking-again.md) |
| Tamper-evident audit you can verify offline | "Detailed logging and auditing" | Yes, with search and download in the browser |
| Why a script was rejected, by whom and when | Not stated | Yes. Reviewers must give a reason |
| What changed since a script was last signed | Not stated | Yes. The reviewer sees each changed line, who approved the last version, and any version that was rejected since |
| User management | "Configurable user permissions based on roles and file types" | Yes, by role and file type |
| A module's formatting files (`.ps1xml`), which `AllSigned` insists on | Not stated | [Yes](../decisions/0014-formatting-files.md), always read by a person |
| Signing without leaving the editor | Not stated | [Visual Studio Code](../decisions/0013-editor.md), with what was found underlined on each line |
| CI/CD signing | Not stated | Yes, with no stored password, from [GitHub](../proof/pipeline/README.md) and [GitLab](../proof/gitlab/README.md). [Azure DevOps](../proof/azure-devops/README.md) and a [ready-made GitHub workflow](../proof/github-workflow/README.md) sign a whole repository, and never ask about the same version twice |
| Splunk, Sentinel and other SIEMs | Splunk | Splunk, Microsoft Sentinel, syslog and HTTPS |
| Service management tools | ServiceNow | Ticket number on every upload, sent with each event. [Webhooks](../guides/webhooks.md) for each step. No ready-made ServiceNow app |
| Dashboard, search, filters | Yes | Yes |
| Accessibility | Not stated | Every page is [checked against WCAG 2.2 AA](../compliance/accessibility.md) on every change. Nobody who relies on a screen reader has tried it |
| Portal branding and support details | Yes | Your logo and help desk details. Colours are fixed |
| Public and private certificates | Yes | Yes, using a certificate you import |
| Compliance help | ACSC, AESCSF, ADHA, Essential Eight | Notes on [ASD Essentials](../compliance/asd-essentials.md) and the [Essential Eight](../compliance/essential-eight.md) only |
| User guides | Yes | Yes |
| Product support | Paid, from Fujitsu | None included |
| Where it runs | On-premises, Azure, AWS | Anywhere containers run; Azure Australia template included |
| Price | Not published | Free, Apache-2.0 |
| Track record | Government customers | None yet. Only a test site, and [a test with five people](../proof/windows-lab/README.md) |

## Where Brigalow is already stronger

- **The key can't be used on files that skipped the checks.** The portal's key signs only what the portal scanned. Asking it to sign anything else is refused.
- **It assumes the sandbox can be fooled.** Automatic signing is limited to scripts made only of known read, calculate and print commands. Everything else goes to a person.
- **Reviewers see evidence.** They get the source, findings with line numbers and what the script did, not just a score.
- **Open source**, so security teams can inspect it.

## Where Macrosine is ahead

1. **Experience with Office macros.** This is most of its market. Brigalow now checks and signs them without Windows, using the newest "V3" signature that ASD asks for, and [Office 2024 accepts the result](../proof/office-macros/README.md). But it's new, and nobody uses it for real work yet. Macrosine also runs macros in a commercial sandbox, and Brigalow can't run them at all.
2. **Very large backlogs.** Brigalow takes 1,000 files at a time and checks up to six at once. Azure's own limit is about 300 an hour. [A report](../guides/signing-report.md) finds what isn't signed on a whole share, and [a script](../guides/send-a-folder.md) sends it all and saves the signed copies. But at about four small files a minute, 100,000 would take weeks, and nobody has tried that many.
3. **Ready-made integrations** with ServiceNow and commercial sandboxes.
4. **More script types.** It says it supports "a range of scripting files". Brigalow accepts `.ps1`, `.psm1`, `.psd1` and `.ps1xml`, Office files with macros, and `.exe`, `.dll`, `.ocx` and `.msi` files.
5. **A supported product** with a vendor to call and government customers already using it.

## Recommended order

1. **Finish testing macros in Microsoft 365 Apps**, which most customers use. [Excel works](../proof/microsoft-365-apps/README.md). Word and PowerPoint presentations need a computer with a licence.
2. **A Windows sandbox**, so fewer ordinary admin scripts need a reviewer. [Trusting commands that only read](../decisions/0010-without-review.md) helps with reports, but not with scripts that change something.
3. **A ServiceNow app.**
4. **A faster sandbox** than Azure's containers, for very large backlogs.
