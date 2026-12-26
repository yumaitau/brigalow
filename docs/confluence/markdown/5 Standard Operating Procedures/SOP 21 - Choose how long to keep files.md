# SOP 21 - Choose how long to keep files

| Procedure |  |
|----|----|
| Purpose | Delete uploaded files once they’re older than your organisation needs |
| Who | Administrator, with the records team’s agreement |
| When | Once, after you start using Brigalow, and when your records policy changes |
| Time | 15 minutes, then a 24-hour wait |

> **Danger:** **Deleted files can’t be got back,** except by restoring a backup of the whole database. Get the records team’s agreement in writing first.

**Before you start**

- Ask your records team how long to keep files you’ve signed, and files that were blocked or rejected. Some may have to be kept by law.
- Check whether anyone needs old files for an investigation. Put those files on hold first (*Administrator Guide*, guide 13).
- Tell the people who upload files. After the period, they can’t download the signed copy again.

**Steps**

1.  Open **Retention**. Note how many files are stored, and how big they are.

2.  Open **Change how long files are kept**. Fill in **Days to keep signed files** and **Days to keep files that weren’t signed**. The shortest is 7. Leave a box empty to keep those files for good.

3.  Choose **Save**.

4.  Read the yellow box. It says when deleting starts and at least how many files will go. If the number surprises you, empty both boxes and save. That stops it straight away.

    ![Deleting starts a day after you save](images/retention.png)

    *Figure 1. Deleting starts a day after you save*

5.  The next day, open **Retention** again. **Files stored now** shows fewer files.

**Check it worked.** The page shows how long each kind of file is kept. In **Audit log**, there’s an entry for your change and one for each file that was deleted.

**If you get an email about a change you didn’t expect,** open **Retention**, empty both boxes and save. Then find out who made the change in **Audit log**, and follow SOP 3 if their account may have been taken over.

**If it goes wrong.** If files you needed have gone, stop it as in step 4. Ask whoever uploaded them for the originals. If that isn’t possible, restore a backup to a separate server with SOP 15 and copy them from there. Backups last 7 days with our Azure template.

**Record.** The records team’s agreement, the periods, who set them and when.
