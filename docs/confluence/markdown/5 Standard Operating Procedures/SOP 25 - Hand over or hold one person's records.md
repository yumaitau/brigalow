# SOP 25 - Hand over or hold one person's records

| Procedure |  |
|----|----|
| Purpose | Give a records officer, an investigator or a court everything about one person’s requests and approvals, and nothing about anyone else that isn’t needed |
| Who | Auditor. An administrator for steps 1 and 2, because only they can put a file on hold |
| When | When a records request or a complaint arrives. **Do step 1 the same day** |
| Time | 30 minutes |

Do this before you change how long files are kept, and before the person’s files get old enough to be deleted. The records stay for good, but the files don’t.

**Steps**

1.  **Put the files that matter on hold.** Open **Scripts**, choose **All**, and search for the ticket number, the file’s name or the person. Open each upload, choose **Put on hold** and give the case number. Every version is an upload of its own.

2.  Open **Retention**. Check that **Files on hold** lists all of them.

3.  Open **Audit log** and search for the person’s name. An old name works here too, but not in steps 1 and 4, so use the one on their page in **Users** there. Choose **Download for Excel**. It has what they did, what other people did with the files they sent, and every reason that was given.

    > **Warning:** **Two people can have the same name,** and the search finds part of a name too. Check the **Login or ID** column. Searching for the person’s sign-in name is safer.

4.  Open **Signed files**, search for the same name and choose **Download for Excel**. It has everything signed that they uploaded or approved.

5.  For the files themselves, open each one and choose **Download the original**. Note its SHA-256.

6.  If someone may challenge the records, choose **Download as evidence** in the audit log as well (SOP 13). It’s the whole log, with everyone in it, so give it only to whoever has to check it.

7.  Read what you’re about to hand over. Entries can name other people, such as reviewers.

**To show what was deleted, and why,** search the audit log for `script.deleted`. Each entry names the file, when it was deleted and how many days files were being kept. Search for `retention.changed` to see who chose that period. The deleted file’s page still has its record.

**Check it worked.** Every upload you expected is in the spreadsheet or on hold. After the next deletion, the files on hold can still be opened.

**If it goes wrong.** If a file was deleted before you put it on hold, its record is still there. The file itself may be in a database backup for 7 days with our template (SOP 15), or with whoever uploaded it.

**Record.** Who asked, what you gave them, when, and the holds. The log records each download and what you searched for.
