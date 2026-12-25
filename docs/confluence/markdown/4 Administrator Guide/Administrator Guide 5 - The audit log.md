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

## 5.2 Give an assessor evidence

![Giving an assessor evidence](images/guide-audit.png)

*Figure 3. Giving an assessor evidence*

1.  Choose **Download as evidence**. This is the whole log, exactly as stored.
2.  Choose **Download for Excel** for a copy that’s easy to read.
3.  Ask your security team for the last entry in the SIEM: its number and its `EntryHash`.
4.  Send all three to the assessor, with the `brig` tool. Whoever runs your server can give you that. It’s inside the Brigalow image.

The assessor checks the evidence file with the `brig` tool:

``` bash
brig audit verify brigalow-audit.jsonl
```

## 5.3 What that check proves, and what it doesn’t

| Question | Does it answer it? |
|----|----|
| Was any entry changed? | Yes |
| Was any entry taken out of the middle, or moved? | Yes |
| Did someone who controls the database rewrite the whole log? | **No.** You need a second copy to compare with |
| Are entries missing from the end? | **No.** You need a second copy to compare with |

There are two ways to get that second copy:

| Set-up | Use |
|----|----|
| **Azure Key Vault** | The copy in Microsoft Sentinel or your other SIEM. Compare the last entry’s number and `EntryHash` |
| **Your own HSM (PKCS#11)** | A signed checkpoint, made with `brigalow-audit checkpoint` and kept somewhere else |

`brigalow-audit` can also use a key in Azure Key Vault, but we’ve only tested that with a stand-in, and our Azure templates don’t set it up. Connect a SIEM if you deploy on Azure.
