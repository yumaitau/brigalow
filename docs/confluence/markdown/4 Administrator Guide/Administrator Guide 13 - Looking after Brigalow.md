# Administrator Guide 13 - Looking after Brigalow

## 13.1 Which version is this?

Choose **Help**, then **About Brigalow** at the bottom. It shows the version, the commit it was built from and who to ask for help. It also links to a list of the libraries, fonts and styles it’s made with, with their licences. Anyone who can sign in can open it. An assessor will ask for this.

![The About page](images/about.png)

*Figure 1. The About page*

## 13.2 A simple routine

| How often | What to do | Procedure |
|----|----|----|
| Every working day | Check files in progress, approvals that are close to closing, and the SIEM, Threat lists and Email pages | SOP 10 |
| Every working day | Rebuild the sandbox image, so malware signatures are fresh | SOP 12 |
| Monthly | Download the audit log, verify it and store it | SOP 13 |
| Every three months | Review who has each role | SOP 5 |
| Every three months, if owners are asked about their files | Look at what’s overdue, and at files that nobody can answer for | SOP 30 |
| When somebody leaves | Hand over the files they look after | SOP 29 |
| Every six months | Practise restoring the database | SOP 15 |
| Every year | Replace the passwords in Key Vault | SOP 18 |
| When there’s a release | Upgrade the test site, then production | SOP 14 |
| Two months before it expires | Replace the signing certificate | SOP 8 |
| When your records policy changes | Choose how long to keep files | SOP 21 |

## 13.3 Take over without a handover

You’re the new administrator, and nobody’s left to ask. In about an hour, this tells you where things stand. You need the **Administrator** role. Someone with Azure access has to help with the last two rows.

| Find out | Where to look | Write down |
|----|----|----|
| Which version this is | The bottom of **Help** | The version, and whether `docs/changes.md` has a newer one |
| Who may approve, and who else is an administrator | **Users**. Choose **Download for Excel** | Every approver, administrator and custodian. Block anyone who’s left (SOP 3) |
| What needs a person, and how many | **Policies**. The ones whose **Limits** column says **In use for uploads that pass every check** or **In use for uploads a person has to approve** (and any that say **In use for scripts a person has to approve**, **In use for programs**, **In use for Office macros**, or **In use for Office macros and programs**) | **Who approves**, and how many approvals |
| Which certificate signs, and when it ends | **Keys**, then the key those policies use | The name it’s issued to, the authority that issued it, and the day it ends. Put that day in your calendar, two months early |
| Whether anything’s wrong now | **Overview**. Then **SIEM**, **Email** and **Threat lists** | Anything that isn’t **Up to date** |
| Which pipelines and tokens use it | **Users**, under **API tokens** and **Builds that need no token**. Then **Folders**, for what’s been sent lately | Who made each token, and when it stops. For the other builds, whether each is still wanted and who can change its branch |
| What’s backed up | The Azure portal: the database, then **Backup and restore**. It holds everything except the signing key, which stays in Key Vault, and the private folder | How many days are kept, and the last time anyone practised a restore (SOP 15) |
| Where the private folder is | Your Azure team. It has `app-command`, `state.json` and `entra.json`, and you can’t upgrade or change settings without it | Where it’s kept, and who can open it |

**If you can’t find the private folder,** Brigalow goes on working, and nothing needs doing in a hurry. Don’t run the deployment tool until you have it, because it’s how the tool knows this site.

**Do these first:** make sure there are two administrators, sign one harmless script from start to finish, and read SOP 9 before you need it.

**If signing has stopped,** look in this order. Each step takes a minute:

1.  **Scripts.** If it says **Nothing can be signed right now**, it says why: a key that’s off, or a certificate that’s ended (SOP 8, or SOP 9 if someone turned it off on purpose).
2.  **Policies.** If it says **Uploads can’t be signed until this is fixed**, it names the policy that’s missing. With several projects, it lists them under each project that isn’t ready.
3.  The page of a file that failed. **Why** says which part didn’t answer: the timestamp service, the sandbox or the signing service.
4.  `/healthz`. If it says `unavailable`, the database or the vault isn’t answering. *When something goes wrong*, in the next guide, has the causes.

## 13.4 What’s kept, and for how long

| Record | Where | How long |
|----|----|----|
| Uploaded files | Database | For good, until you choose a period on the **Retention** page. One person or build can send up to 5 GB in 24 hours unless you change that (see below), so a build that keeps sending the same installer takes about a week to fill 32 GB, not hours. Watch the storage, as below |
| Results, reasons and decisions | Database | Kept, even after the file is deleted |
| Audit log | Database, and your SIEM | Kept in the database. Your SIEM follows its own settings |
| Names and sign-ins | Database | Kept, so old records still make sense |
| Database backups | Azure | 7 days with our template. You can set up to 35 |

## 13.5 Change how much one person or build can send in a day

It’s 5 GB in 24 hours. Whoever runs the server can choose from 1 to 1,000:

| Where Brigalow runs | Setting | Then |
|----|----|----|
| Azure | Add `--gb-a-day 20` to your app command (*Azure Deployment Guide*, section 12), and keep it there. The tool stops if a later run leaves it out | Run the command. Files being checked start again by themselves |
| Your own server | `gb_a_day = 20` under `[intake]` in the settings file | Restart Brigalow |

**Make sure the database has room first.** Our template gives it 32 GB.

Someone who reaches the limit is told so, and that nothing is wrong with the file. In a folder, the rest of the files are listed as **Left out** with that reason, and sending the folder again the next day sends them. A build stops with an error for each one. The limit looks at the last 24 hours, not at the calendar day, and files sent with an API token count towards whoever made it.

## 13.6 Delete old files

The **Retention** page shows how many files Brigalow is storing. You can choose how many days to keep signed files, and files that weren’t signed. SOP 21 has the steps.

![The Retention page](images/retention.png)

*Figure 2. The Retention page*

- **Days count from when a file was signed, blocked, rejected or closed.** Each time a build collects a signed copy, its days start again, so nothing a build still uses is deleted. Someone downloading a copy from the site doesn’t change that. Files on hold, or still being checked or reviewed, are never deleted.
- **A change waits 24 hours,** and every administrator gets an email. If you didn’t expect it, empty both boxes and save. That stops it straight away.
- **The file goes, and the record stays:** its name, size and fingerprint, who decided and why, and what the checks found. Copies on computers keep working.
- **Backups still have it** until they expire. That’s 7 days with our template.
- **The database doesn’t get smaller,** but the space is used again for new files.

Agree on how long to keep uploads with your records team before you start. Uploaded scripts can contain server names and other internal details, and Office files can contain anything that was in the document.

**Watch how full the database gets, especially if you sign programs.** Our template gives it 32 GB, and each program can take up 50 MB. Deleting old files keeps it steady. In the Azure portal, look at the database’s **Storage percent**.

## 13.7 Have owners say whether files are still needed

An approval doesn’t end by itself. So a script that somebody needed for a week can stay signed for years. Brigalow can ask each file’s owner now and then. **It’s off until you turn it on.** You need the **Administrator** role. Auditors can see the setting.

![The setting on the Retention page](images/review-period.png)

*Figure 3. The setting on the Retention page*

1.  Open **Retention**. Under **Months until an owner is asked again**, type a whole number from 1 to 36.
2.  Choose **Save months**.

|  |  |
|----|----|
| When a file is due | That many months after it was signed, or after its owner last said **Still needed**. It’s always at the end of a day in UTC, which is late morning in eastern Australia |
| Files from before you turned it on | They’re spread over the first period, by the day they were signed. With 12 months, a file from 3 March is due on the next 3 March that’s at least two weeks away. Nothing is due in the first two weeks, but the first owners hear within a day or two. So tell people first, and hand over the files of anybody who has left. **Files that were signed on the same day are still due together,** such as a big folder you sent when you started |
| Who’s asked | The owner, two weeks before and when it’s due. Without email, they see it on the **Overview** and in **Signed files** |
| What they can say | **Still needed**, with a reason, or **Stop it**. Each file needs its own answer. There’s no button for several at once, because one click for hundreds of files wouldn’t be a review. That goes for a folder too |
| If they don’t answer | **Nothing is stopped.** A forgotten email mustn’t break a department’s script. The file shows as **Overdue** to administrators and auditors, on the **Overview**, in **Signed files** and in **Numbers for a period** |
| Which files | Only the newest version with each name that can be used. Not ones that were stopped, are on a threat list, or whose key is off. A file that Brigalow has deleted its copy of is still asked about, because it may still run on computers |
| How soon a change shows | Brigalow makes its list of due files once an hour. Answers, stopped files and turned-off keys count at once |

**Changing it.** A change starts straight away. It doesn’t wait 24 hours or need a second person, as deleting files does, because nothing is lost and you can change it back. If you choose a shorter period, no file is due sooner than two weeks from then. Every file that would already be late is due on that day, so there can be many. Empty the box to ask nobody. The answers people gave stay. If you turn it on again, files are spread out again from that day.

**If a lot is overdue,** open **Signed files** and choose **Overdue**. Look for owners who have left, and hand their files over. SOP 30 has the steps for a regular review.

**If nobody is asked when they should be,** check that the file is the newest version, that it has an owner who can open it, and that the **Email** page shows no problem. Brigalow’s own log says `couldn't work out which signed files are due` if the hourly job fails. It tries again after five minutes.

## 13.8 Keep one file for an investigation

A file on hold is never deleted, however old it is. Only administrators and auditors can see the hold. The person who uploaded the file isn’t told, because they may be the one you’re looking into.

1.  Search for the file on **Scripts** and open it.

2.  Near the bottom, choose **Put on hold**.

3.  Say why. A case number is enough. **You can’t take the reason back,** because it goes in the audit log.

    ![A file on hold](images/hold.png)

    *Figure 4. A file on hold*

4.  When the investigation is over, open the file again, choose **End the hold** and say why.

Ending a hold takes 24 hours, and every administrator gets an email. If you didn’t expect one, open the file, put it back on hold and tell your security team. Someone may be trying to get rid of evidence.

**A hold covers one upload.** Each version of a script is an upload of its own, so search for the script’s name or its ticket number, choose **All**, and put every one on hold.

The **Retention** page lists every file on hold. **Do this early.** A hold can’t bring back a file that’s already been deleted.

## 13.9 Show people where to get help

Your help desk’s name, phone, email and web address can appear on every page. On Azure, add `--support-name` and the others when you deploy.

Your organisation’s logo can appear beside its name. It has to be a PNG or SVG file of 256 KB or less. On Azure, add `--logo <file>`. Anywhere else, use the `logo_file` setting.
