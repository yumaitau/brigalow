# Administrator Guide 13 - Looking after Brigalow

## 13.1 A simple routine

| How often | What to do | Procedure |
|----|----|----|
| Every working day | Check files in progress, approvals that are close to closing, and the SIEM, Threat lists and Email pages | SOP 10 |
| Every working day | Rebuild the sandbox image, so malware signatures are fresh | SOP 12 |
| Monthly | Download the audit log, verify it and store it | SOP 13 |
| Every three months | Review who has each role | SOP 5 |
| Every six months | Practise restoring the database | SOP 15 |
| Every year | Replace the passwords in Key Vault | SOP 18 |
| When there’s a release | Upgrade the test site, then production | SOP 14 |
| Two months before it expires | Replace the signing certificate | SOP 8 |

## 13.2 What’s kept, and for how long

| Record | Where | How long |
|----|----|----|
| Uploaded files, results and decisions | Database | Kept. There’s no automatic deletion yet |
| Audit log | Database, and your SIEM | Kept in the database. Your SIEM follows its own settings |
| Names and sign-ins | Database | Kept, so old records still make sense |
| Database backups | Azure | 7 days with our template. You can set up to 35 |

Agree on how long to keep uploads with your records team before you start. Uploaded scripts can contain server names and other internal details, and Office files can contain anything that was in the document.

**Watch how full the database gets, especially if you sign programs.** Our template gives it 32 GB, and each program can take up 50 MB. In the Azure portal, look at the database’s **Storage percent**.

## 13.3 Show people where to get help

Your help desk’s name, phone, email and web address can appear on every page. On Azure, add `--support-name` and the others when you deploy. Brigalow can also show your organisation’s logo, with the `logo_file` setting. The Azure deployment tool can’t set that yet.
