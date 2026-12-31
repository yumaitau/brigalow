# SOP 13 - Collect the month's audit evidence

| Procedure |  |
|----|----|
| Purpose | Keep a checked copy of the audit log somewhere Brigalow can’t reach |
| Who | Auditor or administrator |
| When | On the first working day of each month |
| Time | 15 minutes |

1.  Open **Audit log** and choose **Download as evidence**. This saves `brigalow-audit.jsonl`.

    ![The Audit log page](images/audit-log.png)

    *Figure 1. The Audit log page*

2.  Check it with the `brig` tool, which is inside the Brigalow image. This needs Docker and permission to download from your registry. If you don’t have those, ask your Azure operator to do this step, or to give you a copy of `brig`.

    ``` bash
    az acr login --name <registry>
    docker run --rm -v "$PWD:/work:ro" <registry>.azurecr.io/brigalow:1 \
      brig audit verify /work/brigalow-audit.jsonl
    ```

3.  Check that this is the same log your SIEM has. The tool prints the last entry’s number and hash. Look up that number in your SIEM, and compare the hash:

    ```kusto
    Brigalow_CL | where Seq == <number> | project Seq, EntryHash
    ```

    If you run your own HSM instead of Azure Key Vault, use a signed checkpoint from `brigalow-audit checkpoint`.

4.  Get the month’s list of signed files. Open **Scripts** and choose **Signed files**. Choose **Filter**, set **From** and **To** to the month, and choose **Show**. Then choose **Download for Excel**. Look through **Automatic checks only** for anything you didn’t expect, and check that **Needs a reviewer** is empty. For what was rejected, blocked or never decided, choose **Numbers for a period** and set the same dates. *Explain the numbers for a month*, in the *Administrator Guide*, guide 5, says what each one means.

5.  Save both files, named with the date, where only auditors can change them. **If somebody else sends you a spreadsheet,** check that it’s the one Brigalow made (*Check a spreadsheet somebody gave you*, in the *Administrator Guide*, guide 5).

**Check it worked.** The tool says how many entries it verified, and both hashes are the same. That number is higher than last month’s.

**If it goes wrong.** If verification fails or the hashes differ, **treat it as a security incident**. Keep the file, don’t change anything, and compare it with last month’s copy to find where they first differ.

**Record.** The files, the number of entries, the last hash, how many files were signed, rejected and blocked, and who checked them.
