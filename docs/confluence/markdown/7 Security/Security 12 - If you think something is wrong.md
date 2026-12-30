# Security 12 - If you think something is wrong

| What happened | First step | Procedure |
|----|----|----|
| Someone may be misusing a signing key | Disable the key | SOP 9 |
| A bad file was signed | Find where it went, and stop it on computers | SOP 4 |
| An account may be compromised | Block it | SOP 3 |
| Brigalow says a request no longer matched what was uploaded and approved | Tell your security team, and keep everything as it is | SOP 24 |
| The audit log fails verification | Keep everything as it is, and compare with the SIEM | SOP 13 |
| An upload matched malware or a threat list | Look at the author’s computer, and stop any copies | SOP 17 |

To report a security problem in Brigalow itself, use [GitHub’s private form](https://github.com/yumaitau/brigalow/security/advisories/new). You need a GitHub account, and only the people who look after Brigalow can read it. Without one, tell whoever supplied Brigalow to you, privately. Please don’t open a public issue. We’ll reply within five business days.
