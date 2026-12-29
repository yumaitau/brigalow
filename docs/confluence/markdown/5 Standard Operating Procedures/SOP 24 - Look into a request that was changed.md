# SOP 24 - Look into a request that was changed

| Procedure |  |
|----|----|
| Purpose | Find out why Brigalow refused to sign something because its records didn’t match |
| Who | Administrator, with the security team and the Azure operator |
| When | A file’s page says “What was waiting to be signed no longer matched what was uploaded and approved”. A build pipeline gets the code `record_changed` |
| Time | An hour |

Just before it signs, Brigalow compares the request with the policy, the key, the recorded decisions and the uploaded file. This message means one of them was different. **Nothing was signed.** Nobody can cause this from Brigalow’s pages, so treat it as someone changing the database until you know otherwise.

1.  Tell your security team. Don’t change or delete anything yet.

2.  Open the file’s page. Write down its name, uploader and time, and the ID at the end of the address.

3.  Ask the uploader and the reviewers what they did, and when. Compare that with the page.

4.  Find every entry about it in your SIEM. That copy can’t be changed from Brigalow’s database:

    ```kusto
    Brigalow_CL
    | where Subject == "<ID>"
    | project Seq, TimeGenerated, ActorName, Action, Details
    | order by Seq asc
    ```

    An approval that’s on the page but not here, or that the reviewer didn’t make, was added by someone else.

5.  Download the audit log, verify it and compare it with your SIEM (SOP 13, steps 1 to 3).

6.  Find out who could have reached the database. Look in Azure’s activity log for changes to the database, the vault and Brigalow’s container app. The search at the end of SOP 18 shows every time a password was read.

7.  If you can’t explain it, or anything in steps 3 to 6 doesn’t match:

    - Stop signing by cutting Brigalow off from the vault (SOP 9, step 1). That step also says how to connect it again.
    - The site is down now, so use the search in SOP 9, step 4, to list everything signed since the last time you know the records were right. It includes files from build pipelines. Deal with any you can’t explain with SOP 4.
    - Connect the vault again when your security team agrees, then replace the passwords straight away with SOP 18. Brigalow needs the vault to do that.

**Check it worked.** You know what changed the request, and nobody can do it again. Then ask the uploader to send the file again. It gets its own checks and its own decision.

**If it goes wrong.** If it happens again, or to several files at once, stop signing first and look into it afterwards.

**Record.** The file, its ID, what was different, who changed it and how, and what you did.
