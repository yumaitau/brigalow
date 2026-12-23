# Brigalow and the Essential Eight

> **ASD has moved to [ASD Essentials](asd-essentials.md).** Use this page only if a contract, regulator or policy still asks you for the Essential Eight.

How Brigalow can help with the [Essential Eight maturity model](https://www.cyber.gov.au/business-government/asds-cyber-security-frameworks/essential-eight/essential-eight-maturity-model) (November 2023). The requirements below are summarised, so check the current wording before you rely on them.

**Brigalow doesn't make you compliant, and nobody has certified it.** Your assessor decides. Most of these also need settings on your computers, which Brigalow doesn't manage.

| Requirement | Level | What Brigalow does | What you still do |
| --- | --- | --- | --- |
| Application control restricts scripts to an approved set | 1 to 3 | Signs only scripts that passed checks or a reviewer, with one certificate your rules can name | Turn on App Control or AppLocker. [Our test](../proof/app-control/README.md) shows the rules we used |
| PowerShell uses Constrained Language Mode | 3 | Scripts it signs run with full access under App Control, and others run restricted, [as tested](../proof/app-control/README.md) | Enforce App Control |
| PowerShell module, script block and transcription events are logged centrally | 2 and 3 | Nothing. Windows makes these | Turn them on in Group Policy or Intune |
| Event logs are protected from being changed or deleted | 2 and 3 | Its own log is add-only, each entry is chained to the last, and it can be [sent to your SIEM](../guides/siem.md) | Protect the logs from everything else |
| Only trusted people decide what can run | Supports several | Someone other than the author must approve risky scripts and give a reason to reject them. Nobody can override a block | Review who has each role on the **Users** page |
| Microsoft Office macros are checked and signed | 1 to 3 | Not enough yet. Signing macros is new, off by default and not tested in desktop Office | Use another tool, or block macros |

## Evidence for an assessor

1. Open **Audit log** and choose **Download as evidence**.
2. Check that no entry was changed or taken out of the middle: `brig audit verify brigalow-audit.jsonl`. To show that none are missing from the end, compare the last entry with the copy in your SIEM. If you use a PKCS#11 HSM, you can use a signed checkpoint instead. Checkpoints aren't available with Azure Key Vault yet. See [operations](../operations.md).
3. Choose **Download for Excel** for a version people can read.
