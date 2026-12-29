# Administrator Guide 5 - The audit log

![The audit log and its copies](images/audit-chain.png)

*Figure 1. The audit log and its copies*

Every important action adds an entry: sign-ins, uploads, results, decisions, downloads, access changes, key changes, exports and build pipelines that were refused. For a program or installer, the upload’s entry includes what the uploader said about where it came from. Entries can’t be edited or deleted through Brigalow, and its database login isn’t allowed to either.

![The Audit log page](images/audit-log.png)

*Figure 2. The Audit log page*

## 5.1 Find something

1.  Open **Audit log**.
2.  Type a person’s name, a file’s name or a ticket number, then choose **Search**.
3.  To look at a period, set **From** and **To** before you search.
4.  Choose **Decisions**, **Sign-ins and access** or another filter to narrow it down.
5.  Choose **Entry** and its number to see everything that was stored.

## 5.2 List what’s been signed

Assessors often ask for this first. **Signed files** lists every file Brigalow has signed, who approved it, or that only the automatic checks did.

![Every signed file, and who approved it](images/signed-files.png)

*Figure 3. Every signed file, and who approved it*

1.  Open **Scripts** and choose **Signed files** at the top.
2.  Choose **Automatic checks only** for files nobody read before they were signed, or **Approved by a person** for the rest.
3.  To look at a period, set **From** and **To** before you search. You can also search for a file’s name, a ticket number, the person who uploaded it, or a pipeline’s repository. If you have a copy from a computer, search for its SHA-256 from `Get-FileHash`. That finds the original or the signed copy, unless someone has changed the file since. Files signed for a build system aren’t on this list.
4.  Choose **Download for Excel** for everything the search found. It has the approvers’ full names, the ticket number, what the checks found, when it was last checked again, and the fingerprint of each original.

Files stay on the list after Brigalow deletes its copies. People who only upload see their own files here.

**Brigalow checks these files again every day,** with its newest rules and list of malware. Each file’s page says when, beside **Checked**. If a check couldn’t finish, it says that instead, and Brigalow tries again within a day. Two labels can appear:

| Label | What it means | What to do |
|----|----|----|
| **Now blocked** | Something harmful was found after it was signed, a threat list named it, or a reviewer stopped it. Nobody can download it | SOP 17, straight away |
| **Needs a reviewer** | Brigalow signed it by itself, and its rules have changed. Today it would go to a person. People can still download it | Ask a reviewer who didn’t upload it to read it. The *User Guide*, guide 5, has the steps |

**You can stop any signed file yourself.** Open its page and choose **Stop this file** at the bottom. Reviewers can too, and so can whoever uploaded it. It stops every signed copy of the same file, and Brigalow won’t sign that file again, so check that you have the right one. To stop copies that are already on computers, **Download the block list** and give it to your Windows team. It tells App Control to refuse exactly the files that are now blocked. SOP 4 has the steps, and what it can’t do.

![Files that are now blocked, and the block list](images/signed-blocked.png)

*Figure 4. Files that are now blocked, and the block list*

New malware signatures arrive only when you rebuild the sandbox image (SOP 12). `docs/decisions/0011-checking-again.md` explains how it works.

To see what one key signed, open **Keys**, choose the key, then **See the files it signed**. The list covers files people upload. Signatures your build system asked for are in **Approvals** and the audit log.

## 5.3 Prove who approved one file

For an auditor who has a file from a server and has to show who let it be signed. You need the **Auditor** role. This works after Brigalow has deleted its own copy, too.

1.  On the server, work out the file’s fingerprint in PowerShell, and check its signature:

    ``` powershell
    Get-FileHash .\Restart-Spooler.ps1
    Get-AuthenticodeSignature .\Restart-Spooler.ps1 | Format-List Status, SignerCertificate, TimeStamperCertificate
    ```

    `Valid` means nobody has changed it since it was signed.

2.  In Brigalow, open **Scripts**, then **Signed files**. Paste the fingerprint into the search box and choose **Search**. One result means that this exact file came from Brigalow.

3.  Choose its name. The page says who uploaded it, who approved it and when, and what the checks found. **Passed every check** means that no person approved it.

4.  Choose **See who downloaded it**. The fingerprint there is the signed copy’s, so it’s the one from step 1. The one on the file’s own page is the original’s, before the signature was added, so it’s different.

5.  Open **Audit log** and search for the file’s name. Choose **Entry** beside the approval to see it exactly as it was stored.

6.  To show that the log hasn’t been changed, get the evidence file and check it, as in the next section.

**If the search finds nothing,** the file was changed after it was signed, or something else signed it. It could also have been signed before Brigalow’s database was restored from a backup. Your SIEM still has that:

```kusto
let id = toscalar(Brigalow_CL
  | where Action == "script.downloaded" and tostring(Details.signed_sha256) == tolower("<fingerprint>")
  | project Subject | take 1);
Brigalow_CL | where Subject == id | project TimeGenerated, ActorName, Action, Details | order by TimeGenerated asc
```

If that finds nothing either, look at who the certificate belongs to. If it’s yours, tell your security team straight away (SOP 9).

Keep a picture of the file’s page, the evidence file and the last entry’s `EntryHash` from your SIEM together.

## 5.4 Give an assessor evidence

![Giving an assessor evidence](images/guide-audit.png)

*Figure 5. Giving an assessor evidence*

1.  Choose **Download as evidence**. This is the whole log, exactly as stored.
2.  Choose **Download for Excel** for a copy that’s easy to read.
3.  Ask your security team for the last entry in the SIEM: its number and its `EntryHash`.
4.  Send all three to the assessor, with the `brig` tool. Whoever runs your server can give you that. It’s inside the Brigalow image.

The assessor checks the evidence file with the `brig` tool:

``` bash
brig audit verify brigalow-audit.jsonl
```

It says how many entries it checked and when the file was made, then prints the last entry’s number and hash. **Check that the time is when you downloaded it.** Every download ends with an entry about itself, so the tool warns you if that’s missing. The entry with that number in the SIEM should have the same hash. If the SIEM has later entries from before the file was downloaded, some are missing from the end of the file.

## 5.5 What that check proves, and what it doesn’t

| Question | Does it answer it? |
|----|----|
| Was any entry changed? | Yes |
| Was any entry taken out of the middle, or moved? | Yes |
| Did someone who controls the database rewrite the whole log? | **No.** You need a second copy to compare with |
| Are entries missing from the end? | **Not for certain.** It shows when the file was made, and warns if the file doesn’t end with its own download. Only a second copy proves it |

There are two ways to get that second copy:

| Set-up | Use |
|----|----|
| **Azure Key Vault** | The copy in Microsoft Sentinel or your other SIEM. Compare the last entry’s number and `EntryHash` |
| **Your own HSM (PKCS#11)** | A signed checkpoint, made with `brigalow-audit checkpoint` and kept somewhere else |

`brigalow-audit` can also use a key in Azure Key Vault, but we’ve only tested that with a stand-in, and our Azure templates don’t set it up. Connect a SIEM if you deploy on Azure.
