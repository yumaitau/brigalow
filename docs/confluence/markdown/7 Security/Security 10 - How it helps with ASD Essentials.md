# Security 10 - How it helps with ASD Essentials

In October 2026 the Australian Signals Directorate (ASD) evolved the Essential Eight into [ASD Essentials](https://www.cyber.gov.au/publication/essentials-for-enterprise-it). It rates each action as not effective, partially effective or fully effective in each group of systems, and asks for proof that controls keep working. This is a summary, so check ASD’s wording before you rely on it.

> **Warning:** Brigalow doesn’t make you compliant, and nobody has certified it. Your assessor decides.

| Principle | What Brigalow does | What you still do |
|----|----|----|
| **Trustworthy software** (PRO-07). Only verified and authorised software runs | Checks each script, macro, program or installer you send it, records who authorised it, and signs it so Windows can tell | Turn on App Control, which is what stops everything else. `AllSigned` covers scripts only. Keep a register of exceptions with end dates |
| **Trustworthy software** (PRO-07). ASD’s transition guide says arrangements for trusted macro publishers can be evidence | Has a person read every macro, then signs it with Microsoft’s V3 signature. Office 2024 and Excel in Microsoft 365 Apps accept it | Set Office to run only macros and add-ins from trusted publishers, and turn macros off for people who don’t need them |
| **Trustworthy software** (PRO-07). Administrative tools are limited to an approved set and known places | Gives you an approved set of administrative scripts | Limit where they run, and who can run them |
| **Cyber supply chain security** (PRO-16). Software is checked before use | Scans each file and compares it with threat lists. Runs scripts in a sandbox. Records where each program or installer came from, and has a person check it | Check the supplier. Brigalow can’t tell you what a program does. Cover software it doesn’t take, such as drivers and `.msix` packages |
| **Centralised event logging** (DET-01). Logs are protected, and sent to a central store | Its own log is add-only and chained, and goes to your SIEM | Protect that store, and collect your other logs |
| **Secure administration** (PRO-05). Administrative changes are recorded | Records changes made in Brigalow to people’s access, projects, policies and keys | Record changes to your Entra ID groups, and what scripts change on your computers |
| **Identity, credential and access management** (PRO-13). Passwords left in code are found | Spots one common way of writing a password in a script, and sends it to a reviewer | Use a proper secret scanner on your scripts and everything else |

**What it doesn’t cover.** Watching what runs on computers, patterns in how people get access (DET-04), computer settings (PRO-04), which include Office’s macro settings, and the rest of ASD Essentials.

## 10.1 If you still report on the Essential Eight

[ASD’s transition guide](https://www.cyber.gov.au/publication/transitioning-from-the-essential-eight) says to keep meeting any obligation that asks for the Essential Eight. Old maturity levels don’t turn into new ratings, but you can use evidence again if it’s current.

| Requirement | Level | What Brigalow does | What you still do |
|----|----|----|----|
| Application control limits programs, libraries, installers and scripts to an approved set | 1 to 3 | Signs only files that passed the checks or a reviewer, with a certificate your rules can name | Turn on App Control or AppLocker, and write rules for everything else you run |
| PowerShell uses Constrained Language Mode | 3 | Signed scripts run with full access under App Control, and others are restricted | Enforce App Control |
| PowerShell events are logged centrally | 2 and 3 | Nothing. Windows makes these | Turn them on in Group Policy or Intune |
| Event logs are protected from change | 2 and 3 | Its own log is add-only and chained, and goes to your SIEM | Protect your other logs |
| Macros are checked for malicious code before they’re signed | 3 | Scans each file, and a person reads every macro | Choose reviewers who read VBA |
| Only macros from a trusted publisher run, and only with a V3 signature | 3 | Makes only V3 signatures. Office 2024 and Excel in Microsoft 365 Apps accept them with the V3-only policy on | Test your version (SOP 19), then set the Office policies in the *Administrator Guide*, guide 10 |
| Macros can’t call Windows directly | 2 and 3 | Points these out to the reviewer | Block them on your computers |
| Macros are off for people who don’t need them, blocked in files from the internet and scanned by antivirus, and people can’t change the settings | 1 to 3 | Nothing. These are settings on your computers | Set them in Group Policy or Intune |

## 10.2 Evidence for an assessor

| Evidence | Where it comes from |
|----|----|
| What was signed, blocked or rejected, who decided and why | The audit log, downloaded for Excel |
| That those records haven’t been changed | The audit log downloaded as evidence and verified (SOP 13), then compared with an earlier checkpoint or your SIEM’s copy. Without that comparison, a database owner could have rewritten all of it |
| Regular reviews and tests | Your records from SOPs 5, 10, 13 and 15 |
| How Brigalow relates to each ISM control, a hardening guide and the rest of what an assessor asks for | `docs/assurance` in the source |
| Where each program came from | The audit log, and the file’s page in Brigalow |
| Unapproved scripts, macros and programs not running | Your own test on a computer. Brigalow can’t show this |
