# Solution Design 2 - What it has to do

## 2.1 The problem

PowerShell scripts run much of a Windows organisation, and attackers use them too. Windows can be told to run only signed scripts, but that raises three questions: who signs them, how do they know what they’re signing, and where does the key live? In many places the answers are “whoever has the certificate”, “they don’t” and “on someone’s laptop”. Office macros, programs and installers raise the same questions.

## 2.2 What it must do

| ID | Requirement | Section |
|----|----|----|
| F1 | People upload PowerShell scripts in a browser, or from a pipeline | 5 |
| F2 | Every script is scanned for malware, read by rules, and run in isolation before a decision | 5 |
| F3 | Harmless scripts are signed without waiting for a person | 5 |
| F4 | Risky scripts need approval from someone other than whoever sent them | 5, 6 |
| F5 | Dangerous files can’t be signed by anyone | 5 |
| F6 | A rejection says who, when and why | 5 |
| F7 | Signatures are standard and work on Windows without extra software | 6 |
| F8 | Administrators manage people and roles, and what they can upload | 9 |
| F9 | Uploads, decisions, signatures, downloads and changes are recorded, searchable and exportable | 10 |
| F10 | The audit log can go to a SIEM | 8, 10 |
| F11 | People are emailed when something needs them, and reminded | 8, 11 |
| F12 | Uploads are compared with threat lists, and again after signing | 5, 8 |
| F13 | If it’s turned on, macros in Office files are checked, read by a person and signed | 5, 6 |
| F14 | If it’s turned on, programs and installers are checked, approved by a person who’s told where they came from, and signed | 5, 6 |

## 2.3 How well it must do it

| ID | Requirement | How it’s met |
|----|----|----|
| N1 | Signing keys can’t be copied | HSM keys marked non-exportable |
| N2 | Data stays in Australia | Templates accept only Australian regions. Section 14 lists the exceptions |
| N3 | A failure never causes a signature | Every check has to finish and match |
| N4 | Changes to the audit log can be detected | Chained entries, an offline checker and a SIEM copy |
| N5 | Scripts and Office files up to 20 MB, programs and installers up to 50 MB | The sandbox is tested with scripts of nearly 20 MB and a program of nearly 50 MB. A 3 MB script has been signed on Azure |
| N6 | Usable without training | Plain wording, built-in guides, and every result says what to do next |
| N7 | Works on phones and with keyboards | Every change is checked against the WCAG 2.2 A and AA rules that a program can test, with contrast, at two widths and in light and dark colours. We check the keyboard ourselves when pages change a lot. Nobody who relies on a screen reader has tried it yet |
