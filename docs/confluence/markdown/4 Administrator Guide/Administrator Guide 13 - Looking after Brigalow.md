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
| When your records policy changes | Choose how long to keep files | SOP 21 |

## 13.2 What’s kept, and for how long

| Record | Where | How long |
|----|----|----|
| Uploaded files | Database | For good, until you choose a period on the **Retention** page |
| Results, reasons and decisions | Database | Kept, even after the file is deleted |
| Audit log | Database, and your SIEM | Kept in the database. Your SIEM follows its own settings |
| Names and sign-ins | Database | Kept, so old records still make sense |
| Database backups | Azure | 7 days with our template. You can set up to 35 |

## 13.3 Delete old files

The **Retention** page shows how many files Brigalow is storing. You can choose how many days to keep signed files, and files that weren’t signed. SOP 21 has the steps.

![The Retention page](images/retention.png)

*Figure 1. The Retention page*

- **Days count from when a file was signed, blocked, rejected or closed.** Each time a build collects a signed copy, its days start again, so nothing a build still uses is deleted. Someone downloading a copy from the site doesn’t change that. Files on hold, or still being checked or reviewed, are never deleted.
- **A change waits 24 hours,** and every administrator gets an email. If you didn’t expect it, empty both boxes and save. That stops it straight away.
- **The file goes, and the record stays:** its name, size and fingerprint, who decided and why, and what the checks found. Copies on computers keep working.
- **Backups still have it** until they expire. That’s 7 days with our template.
- **The database doesn’t get smaller,** but the space is used again for new files.

Agree on how long to keep uploads with your records team before you start. Uploaded scripts can contain server names and other internal details, and Office files can contain anything that was in the document.

**Watch how full the database gets, especially if you sign programs.** Our template gives it 32 GB, and each program can take up 50 MB. Deleting old files keeps it steady. In the Azure portal, look at the database’s **Storage percent**.

## 13.4 Keep one file for an investigation

A file on hold is never deleted, however old it is. Only administrators and auditors can see the hold. The person who uploaded the file isn’t told, because they may be the one you’re looking into.

1.  Search for the file on **Scripts** and open it.

2.  Near the bottom, choose **Put on hold**.

3.  Say why. A case number is enough. **You can’t take the reason back,** because it goes in the audit log.

    ![A file on hold](images/hold.png)

    *Figure 2. A file on hold*

4.  When the investigation is over, open the file again, choose **End the hold** and say why.

Ending a hold takes 24 hours, and every administrator gets an email. If you didn’t expect one, open the file, put it back on hold and tell your security team. Someone may be trying to get rid of evidence.

The **Retention** page lists every file on hold. **Do this early.** A hold can’t bring back a file that’s already been deleted.

## 13.5 Show people where to get help

Your help desk’s name, phone, email and web address can appear on every page. On Azure, add `--support-name` and the others when you deploy.

Your organisation’s logo can appear beside its name. It has to be a PNG or SVG file of 256 KB or less. On Azure, add `--logo <file>`. Anywhere else, use the `logo_file` setting.
