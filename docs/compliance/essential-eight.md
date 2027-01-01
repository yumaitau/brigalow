# Brigalow and the Essential Eight

> **ASD has moved to [ASD Essentials](asd-essentials.md).** Use this page only if a contract, regulator or policy still asks you for the Essential Eight.

How Brigalow can help with the [Essential Eight maturity model](https://www.cyber.gov.au/business-government/asds-cyber-security-frameworks/essential-eight/essential-eight-maturity-model) (November 2023). The requirements below are summarised, so check the current wording before you rely on them.

**Brigalow doesn't make you compliant, and nobody has certified it.** Your assessor decides. Most of these also need settings on your computers, which Brigalow doesn't manage.

| Requirement | Level | What Brigalow does | What you still do |
| --- | --- | --- | --- |
| Application control restricts programs, libraries, scripts and installers to an approved set | 1 to 3 | Signs only files that passed checks or a reviewer, with one certificate your rules can name. Programs and installers are off by default, and a person approves every one | Turn on App Control or AppLocker. We tested App Control: [the rules we used](../proof/app-control/README.md), and [what it blocked](../proof/windows-lab/README.md#on-windows) |
| PowerShell uses Constrained Language Mode | 3 | Scripts it signs run with full access under App Control, and others run restricted, [as tested](../proof/app-control/README.md) | Enforce App Control |
| PowerShell module, script block and transcription events are logged centrally | 2 and 3 | Nothing. Windows makes these | Turn them on in Group Policy or Intune |
| Event logs are protected from being changed or deleted | 2 and 3 | Its own log is add-only, each entry is chained to the last, and it can be [sent to your SIEM](../guides/siem.md) | Protect the logs from everything else |
| Only trusted people decide what can run | Supports several | Someone other than whoever sent it must approve risky scripts, and every macro, program and installer. They give a reason to reject one. Nobody can override a block | Review who has each role on the **Users** page |
| Office macros are checked for malicious code before they're signed | 3 | Scans each file, and a person reads every macro. This is off by default | Choose reviewers who read VBA |
| Only Office macros from a trusted publisher run (or from a sandbox or Trusted Location), and only with a V3 signature | 3 | Makes only V3 signatures. [Office 2024](../proof/office-macros/README.md) and [Excel in Microsoft 365 Apps](../proof/microsoft-365-apps/README.md) accept them with the V3-only policy on | Test it with your version of Office, then set Office's macro policies, and the one that makes add-ins need a signature |
| Office macros can't call Windows directly (Win32 API) | 2 and 3 | Points these out to the reviewer | Block them on your computers |
| Office macros are off for people who don't need them, blocked in files from the internet and scanned by antivirus, and people can't change the settings | 1 to 3 | Nothing. These are settings on your computers | Set them in Group Policy or Intune |

## Evidence for an assessor

1. Open **Audit log** and choose **Download as evidence**.
2. Check that no entry was changed or taken out of the middle: `brig audit verify brigalow-audit.jsonl`. It prints the last entry's number and hash. Compare the last entry with the copy in your SIEM too. That shows that none are missing from the end, and that nobody rebuilt the whole log. If you use a PKCS#11 HSM, you can use a signed checkpoint instead. See [operations](../operations.md).
3. Choose **Download for Excel** for a version people can read.
