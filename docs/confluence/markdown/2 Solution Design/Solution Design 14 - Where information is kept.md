# Solution Design 14 - Where information is kept

| Information | Where | Leaves Australia? |
|----|----|----|
| Uploaded files, decisions, audit log, names | Database in your region | No |
| Backups | The same region | No |
| Signing key and passwords | Key Vault in your region | No |
| Audit entries for Sentinel | Log Analytics in your region | No |
| Audit entries for another SIEM | Wherever it’s hosted. They include names, file names, where programs came from, and reviewers’ reasons | That depends on your SIEM |
| Sign-in | Microsoft Entra ID | That depends on your Microsoft tenant, not Brigalow |
| Emails | Your Microsoft 365 tenant | That depends on your Microsoft tenant |
| Fingerprint for a timestamp | The timestamp service you choose | Possibly |
| Fingerprint for Artifact Signing | Japan East, if you turn it on | Yes |

A fingerprint can’t be turned back into a file.
