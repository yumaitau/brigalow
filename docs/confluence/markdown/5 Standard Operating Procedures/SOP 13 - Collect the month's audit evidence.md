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

3.  Check that nothing is missing from the end. Note the last entry’s `seq` and `entry_hash`, then compare them with the copy in your SIEM:

    ```kusto
    Brigalow_CL | where Seq == <number> | project Seq, EntryHash
    ```

    If you run your own HSM instead of Azure Key Vault, use a signed checkpoint from `brigalow-audit checkpoint`.

4.  Save the file, named with the date, where only auditors can change it.

**Check it worked.** The tool says how many entries it verified, and both hashes are the same.

**If it goes wrong.** If verification fails or the hashes differ, **treat it as a security incident**. Keep the file, don’t change anything, and compare it with last month’s copy to find where they first differ.

**Record.** The file, the number of entries, the last hash, and who checked it.
