# Brigalow and ASD Essentials

In October 2026 the Australian Signals Directorate (ASD) evolved the Essential Eight into **ASD Essentials**. This page says which parts of [ASD Essentials for enterprise IT](https://www.cyber.gov.au/publication/essentials-for-enterprise-it) Brigalow can help with, and which it can't. The actions are summarised, so check ASD's wording before you rely on them.

**Brigalow doesn't make you compliant, and nobody has certified it.** Your assessor decides.

## What changed

| | Essential Eight | ASD Essentials |
| --- | --- | --- |
| Made of | Eight strategies | Principles, each with actions |
| Applied to | The whole organisation | Eight groups of systems, called domains |
| Rated as | Maturity Level 1, 2 or 3 | Not assessed, not effective, partially effective or fully effective, for each action in each domain |
| Asks | Is the control in place? | Is it working, and can you show it? |

[ASD's transition guide](https://www.cyber.gov.au/publication/transitioning-from-the-essential-eight) says old maturity levels don't turn into new ratings, though evidence you already have can be used again if it's current. It also says to keep meeting any obligation that still asks for the Essential Eight. For those, see [Brigalow and the Essential Eight](essential-eight.md).

## Where Brigalow helps

Scripts mostly come under **Trustworthy software (PRO-07)**, which replaces application control and the macro strategy.

| Principle | Action, in short | What Brigalow does | What you still do |
| --- | --- | --- | --- |
| **Trustworthy software** (PRO-07) | Only supported, verified and authorised software runs. Exceptions are few, approved, time-limited and reviewed | Checks each PowerShell script, records who authorised it, and signs it so Windows can tell. Nobody can override a block | Turn on App Control or `AllSigned`. Without them, unsigned scripts still run. Keep your own register of exceptions, because Brigalow doesn't give a signed script an end date |
| **Trustworthy software** (PRO-07) | Office macros are part of this. ASD's transition guide says trusted publisher arrangements can be evidence | A person reads every macro, then it's signed with Microsoft's V3 signature. This is off by default. [Office 2024 accepts it](../proof/office-macros/README.md), and we haven't tested other versions | Set Office to run only macros from trusted publishers, and turn macros off for people who don't need them |
| **Trustworthy software** (PRO-07) | Administrative tools are limited to an approved set, and run only from known places | Gives you an approved set of administrative scripts | Limit where they run, and who can run them |
| **Cyber supply chain security** (PRO-16) | Software is checked for integrity and authenticity before use | Scans each script, compares it with threat lists and runs it in a sandbox. It checks signed scripts again when a list changes | Everything that isn't a PowerShell script or an Office macro |
| **Centralised event logging** (DET-01) | Logs can't be changed or deleted, and important ones go to a central store | Its own log is add-only and chained, and can be [sent to your SIEM](../guides/siem.md) over an encrypted connection | Protect the central store, and collect logs from your other systems |
| **Secure administration** (PRO-05) | Administrative changes are recorded, with who, when and what | Records changes made in Brigalow to people's access, projects, policies and keys | Record changes to your Entra ID groups, and what scripts change on your computers. Brigalow doesn't see either |
| **Identity, credential and access management** (PRO-13) | Passwords left in code and files are found | Spots one common way of writing a password in a script, and sends that script to a reviewer | Use a proper secret scanner on your scripts and everything else |

## Where it doesn't help

- **Office's macro settings** (PRO-04). Turning macros off, blocking the ones from the internet and stopping people changing the settings all happen on your computers.
- **Watching what runs** (DET-04). Turn on PowerShell logging and use your endpoint protection.
- **Setting up computers** (PRO-04). Brigalow signs scripts, but your team manages the settings that trust them. [Our test](../proof/app-control/README.md) shows the rules we used.
- **Everything else in ASD Essentials,** including patching, backups, sign-in, governance and incident response.

## Evidence for an assessor

ASD looks for proof that a control keeps working, not only that it was switched on. Brigalow can give you:

| Evidence | Where it comes from |
| --- | --- |
| Which scripts were signed, blocked or rejected, who decided, when and why | **Audit log**, then **Download for Excel** |
| Proof that nobody changed those records | **Download as evidence**, then `brig audit verify brigalow-audit.jsonl`. Compare the last entry with your SIEM's copy to show that none are missing from the end |
| Regular access reviews, daily checks and restore tests | The records you keep from the Standard Operating Procedures |
| Signed scripts being checked again when threat lists change | **Threat lists**, and `threat.found_later` in the audit log |
| Unapproved scripts not running | Your own App Control or `AllSigned` test on a computer. Brigalow can't show this |

An assessor will look at each domain separately. Scripts for servers, administrators and staff computers may need their own evidence.

## Where this comes from

We read two ASD publications from October 2026: *ASD Essentials for enterprise IT* and *Transitioning from the Essential Eight*. The guide doesn't give a date when the Essential Eight ends. ASD may update both, so check [cyber.gov.au/essentials](https://www.cyber.gov.au/essentials).
