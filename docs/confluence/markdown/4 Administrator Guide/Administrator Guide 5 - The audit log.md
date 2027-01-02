# Administrator Guide 5 - The audit log

![The audit log and its copies](images/audit-chain.png)

*Figure 1. The audit log and its copies*

These actions add an entry: sign-ins, uploads, results, decisions, downloads, stopped files, exports, build pipelines that were refused, and changes to access, keys, policies, projects, API tokens, how long files are kept and the server’s rules. Someone who signs in but is blocked, or has no role yet, gets one too. So does an action that was refused, and a sign-in that couldn’t be finished, once an hour for each person or address. **Opening a page doesn’t.** Your sign-in service has its own log of sign-ins. Entries have the network address somebody used, if your site is set up for it (*When nobody is using a page*, in guide 1). For a program or installer, the upload’s entry includes what the uploader said about where it came from. Entries can’t be edited or deleted through Brigalow, and its database login isn’t allowed to either.

![The Audit log page](images/audit-log.png)

*Figure 2. The Audit log page*

## 5.1 Find something

1.  Open **Audit log**.
2.  Type a person’s name, a file’s name or a ticket number, then choose **Search**.
3.  To look at a period, choose **Filter**, set **From** and **To**, then choose **Show**. To see every date again, choose the dates above the list.
4.  Choose **Decisions**, **Sign-ins and access** or another filter to narrow it down.
5.  Choose **Entry** and its number to see everything that was stored.
6.  To keep or hand over what you found, choose **Download for Excel**. It has every entry that matches your search, the dates and the filter, oldest first, not only the ones on the page. **Download as evidence** is always the whole log, because part of it can’t be checked.

**Searching for a person finds more than what they did.** It also finds what happened to the files they sent, such as who approved or rejected each one, and changes to their access. The log records each download, and what was searched for.

## 5.2 List what’s been signed

Assessors often ask for this first. **Signed files** lists every file Brigalow has signed, who approved it, or that only the automatic checks did.

![Every signed file, and who approved it](images/signed-files.png)

*Figure 3. Every signed file, and who approved it*

1.  Open **Scripts** and choose **Signed files** at the top.

2.  Choose **Automatic checks only** for files nobody read before they were signed, or **Approved by a person** for the rest.

3.  To look at a period, choose **Filter**, set **From** and **To**, then choose **Show**. To see every date again, choose the dates above the list. You can also search for a file’s name, a ticket number, the person who uploaded it, or a pipeline’s repository. If you have a copy from a computer, search for its SHA-256 from `Get-FileHash`. That finds the original or the signed copy, unless someone has changed the file since. Files signed for a build system aren’t on this list.

4.  Choose **Download for Excel** for everything the search found. It has the approvers’ full names, the ticket number, what the checks found, when it was last checked again, and the fingerprint of each original. Near the end are the rules each file was signed under: **Policy**, **Approvals needed**, and **What was signed without a person then**, which says **Not known** for files from before version 1.85. Then **Downloaded by** has everybody who has downloaded the signed copy, and each build that did. After it comes **Approvers who got or lost the role within a week**. These five are empty for people who only upload. After those, **Checked by** has the version of Brigalow that checked the file, and a short code for its rules. It says **Not known** for files from before version 1.103, because Brigalow didn’t keep that yet.

    The next seven columns are for files that a build sent: **Build system**, **Repository**, **Branch or tag**, **Commit**, **Environment**, **Workflow or pipeline** and **Run number**. The build system vouches for them. **Not known** means that it didn’t say, or that Brigalow didn’t keep it. They’re empty for a file from a person or an API token. **Where it came from,** further to the left, is different: it’s what somebody typed about a program. After those come five more: **Owner**, **Look at it again by (UTC)**, **Last answer**, **Answered by** and **Answered (UTC)**. The date is empty if nobody is asked about the file. If your organisation has a protective marking, its column is still the very last one.

**To check a few files at random,** open each one from the **Link** column. Its page says who uploaded it and who approved it, when, and what the checks found. **The rules it was signed under** has the policy, how many approvals that needed, and what Brigalow signed without a person on that day, even if the rules have changed since. You see that as an auditor, administrator or reviewer. Brigalow knows who uploaded a file, not who wrote it. For that, ask them, or look at the ticket.

![The rules a file was signed under](images/rules-then.png)

*Figure 4. The rules a file was signed under*

**Look at About the approval, if it’s there.** It appears when an approver was given the role in Brigalow, or unblocked, in the week before, or lost it or was blocked in the week after. It says who changed it. An administrator could make a friend an approver for ten minutes, to get one file through. It’s often fine, such as somebody’s first week or last day, so ask before you conclude anything. **See every change to them** opens the rules that were changed on the server.

![Somebody was an approver for ten minutes](images/short-lived.png)

*Figure 5. Somebody was an approver for ten minutes*

It only knows about roles that were given in Brigalow, and somebody may have the role from a group as well. **Roles that come from a group are changed in Entra ID,** so look in Entra ID’s own audit log for who joined the approvers’ group, and when.

**An older version still says `Valid` in Windows,** because its signature is still good. If a newer file with the same name has been signed for the same project, the older one’s page says so and links to it. **The newest is the one that was sent last,** whatever order they were approved or signed in. Sending an old one again doesn’t make it the newest, unless a newer one had been signed by then and somebody approved going back.

**A file marked Key turned off** was signed with a key that somebody has stopped since. That only happens in an emergency (SOP 9), so ask your security team before anyone uses it. When you replace a key as planned (SOP 8), the old one stays active and nothing is marked. In the spreadsheet, look at two more columns: **SHA-256 of the signed copy**, which is empty until somebody downloads it, and **A newer file with this name was signed**. To check every file on a server at once, see *Find out which files are current*, next.

![An older version’s page](images/replaced.png)

*Figure 6. An older version’s page*

Files stay on the list after Brigalow deletes its copies. People who only upload see their own files here.

**Brigalow checks these files again every day,** with its newest rules and list of malware. Each file’s page says when, beside **Checked**. If a check couldn’t finish, it says that instead, and Brigalow tries again within a day. Two labels can appear:

| Label | What it means | What to do |
|----|----|----|
| **Now blocked** | Something harmful was found after it was signed, a threat list named it, or a reviewer stopped it. Nobody can download it | SOP 17, straight away |
| **Needs a reviewer** | Brigalow signed it by itself, and its rules have changed. Today it would go to a person. People can still download it | Ask a reviewer who didn’t upload it to read it. The *User Guide*, guide 5, has the steps |

**You can stop any signed file yourself.** Open its page and choose **Stop this file** at the bottom. Reviewers can too, and so can whoever uploaded it or looks after it. It stops every signed copy of the same file, and Brigalow won’t sign that file again, so check that you have the right one. To stop copies that are already on computers, **Download the block list** and give it to your Windows team. It tells App Control to refuse exactly the files that are now blocked. SOP 4 has the steps, and what it can’t do.

![Files that are now blocked, and the block list](images/signed-blocked.png)

*Figure 7. Files that are now blocked, and the block list*

New malware signatures arrive only when you rebuild the sandbox image (SOP 12). `docs/decisions/0011-checking-again.md` explains how it works.

To see what one key signed, open **Keys**, choose the key, then **See the files it signed**. The list covers files people upload. Signatures your build system asked for are in **Approvals** and the audit log.

## 5.3 Explain the numbers for a month

A manager wants to know how signing is going, or whether there are enough reviewers. You need the **Administrator** or **Auditor** role.

1.  Open **Scripts**, choose **Signed files**, then **Numbers for a period**.
2.  Set **From** and **To** to the month, and choose **Show**. Without dates, it counts everything since the start.

![What became of every upload in a month](images/numbers.png)

*Figure 8. What became of every upload in a month*

Each upload is in exactly one row, so the rows add up to the number at the top. It goes by the day a file was **uploaded**. **Signed files** goes by the day it was **signed**, so the two can differ by a few at each end of a month.

| Row | What to tell a manager |
|----|----|
| **Signed by the checks alone** | The checks found nothing risky, so nobody read them. That’s the time you saved. Which files that goes for is your organisation’s choice (SOP 22) |
| **Signed after a person approved** | Somebody who didn’t upload it said yes, and their name is kept |
| **Rejected by a person** | A reviewer said no and why. A corrected one counts again, as a new upload |
| **Blocked by the checks** | Something Brigalow never signs. It can be malware, or an old habit in a harmless script. **A high number doesn’t prove an attack.** Look at a few before you say what it means |
| **Taken back** | The author changed their mind |
| **Not decided in time** | No reviewer answered before the request closed. More than a few means that you need more reviewers |
| **Couldn’t finish** | A service was away, or a key was turned off. If it isn’t close to zero, see *When something goes wrong* |
| **Waiting for a person now** and **Being checked or signed now** | Not finished. They move to another row later, so last month’s numbers can still change a little |

**The work for reviewers** has how long decisions took, from the end of the checks. Half were quicker than the first number. The longest can be one file over a holiday. Under it is how many uploads each reviewer decided. If one person decides nearly everything, make somebody else an approver too. These numbers can’t show how carefully anybody read a file, so don’t use them to judge people.

**Are signed files still needed?** appears if you have owners asked about their files. **Overdue now** and **Due within two weeks** are how things stand today, whatever dates you chose. The third number is how often an owner said **Still needed** in the period. An overdue file can still be used, so this shows how well people keep up, not how much is wrong.

**An example you can adapt:** “In December, people and builds uploaded 327 files. 212 had nothing risky in them, and were signed at once. A person read and approved 74, and turned down 11. The checks stopped 19. Half of the decisions took under three and a half hours. Two requests closed with no answer, and two people do all the reviewing.”

**What it leaves out:** files that Brigalow didn’t accept at all, and hashes that a build system signs with a policy of its own. A file that was signed and stopped later still counts as signed. **Now blocked** on **Signed files** has those.

## 5.4 See who approves whom

For auditors and administrators who want to know whether approvals mean something. Open **Scripts**, **Signed files**, then **Who approves whom**. It counts the files that were signed after a person approved them, in the last 90 days.

![Who approves whom](images/who-approves.png)

*Figure 9. Who approves whom*

| Column | What it means |
|----|----|
| **Files** | How many of this author’s files this reviewer approved |
| **And back** | How many of the reviewer’s own files the author approved |
| **Quick** | How many were approved less than a minute after the checks had finished |

**These are numbers, not a verdict.** Two people in a small team approve each other’s files because there’s nobody else, and a three-line script takes seconds to read. Brigalow doesn’t mark anybody, tell anybody or stop anything because of this. It’s a reason to ask, when two people in a large team only ever approve each other, or when long files are approved quickly.

It has limits. **Quick** can’t show somebody who approved in seconds a file that had waited for an hour. Files sent with an API token count for whoever made the token. A build’s files are under the build, because Brigalow doesn’t know who wrote them.

**If one approval isn’t enough,** make a review policy that needs two, or that names who may approve (*Create a policy*, in guide 3).

## 5.5 Find out which files are current

For whoever looks after a module or a shared folder of scripts, and needs to know which copies on a server are the newest signed ones. **Ask an auditor, a reviewer or an administrator for the spreadsheet in step 1.** Someone who only uploads sees only their own files, so theirs can say **Current** when a colleague has had a newer one signed.

1.  Open **Scripts**, then **Signed files**. Clear the search, and choose **Download for Excel**. The list has to be complete, or a file that’s fine looks like one Brigalow doesn’t know.

2.  Copy the spreadsheet and `Get-SigningReport.ps1` to a Windows computer that can open the folder. `docs/guides/signing-report.md` says how to get the script.

3.  Run it with `-SignedFiles`:

    ``` powershell
    .\Get-SigningReport.ps1 -Path \\files\scripts\Contoso.Tools -SignedFiles .\brigalow-signed-files.csv
    ```

4.  Open the report, and look at **In Brigalow**:

    | It says | What it means | What to do |
    |----|----|----|
    | **Current** | It’s the newest signed copy with that name | Nothing |
    | **Signed under another name** | It’s a real signed copy of a file with a different name, which **About that** gives. Someone may have renamed it for convenience. They may also have had an old version signed again as something else, and given it the current one’s name | Open its page with the **Link**, and check that it’s what its name says |
    | **Replaced by a newer one** | It’s a real signed copy, and **About that** says when a newer one was signed. That can be the earlier of the two times, if this one was approved later | Download the newer one and copy it over |
    | **Blocked since it was signed** | Someone stopped it, or something harmful was found. **About that** says why | Delete it, and follow SOP 4 |
    | **Signed with a key that was turned off** | Your organisation stopped the key in an emergency | Don’t run it. Ask your security team what was wrong, then get it signed with the new key |
    | **Needs a reviewer** | Nobody read it before it was signed, and today a person would have to. It still works | Ask a reviewer to read it (*User Guide*, guide 5) |
    | **Not a signed copy from Brigalow** | It isn’t signed, somebody else signed it, or it’s changed since. **Result** says which | See the first column |

**To account for a pile of scripts at once,** put them in one folder and run the same command there. The report also has **Uploaded by**, **Approved by**, **Ticket or change number** and a **Link** to each file’s page, where you can read what the checks found and any reason that was given. **Automatic checks only** means that no person approved it. A file that says **Not a signed copy from Brigalow** may have been changed since: search **Signed files** for its name, and compare it with that copy.

**A spreadsheet or report can be changed by anyone who has the file.** If somebody hands you one as proof, see *Check a spreadsheet somebody gave you*, below. The report from `Get-SigningReport.ps1` is made on a computer, not by Brigalow, so that way doesn’t work for it. Run the script yourself instead.

It goes by names. Two different files with the same name in one project look like versions of each other, unless they came in folders and were in different places there. An Office file counts as changed as soon as someone saves it.

## 5.6 Check a spreadsheet somebody gave you

For an auditor or administrator who’s handed a list as proof, and wants to know that nobody has taken a line out or changed a name. It works for every `.csv` file that Brigalow makes: signed files, the audit log, users, and a folder’s report.

1.  Save the file as it was sent to you. **Don’t open it in Excel and save it,** because that changes it.

2.  Work out its fingerprint in PowerShell:

    ``` powershell
    (Get-FileHash -Algorithm SHA256 -Path .\brigalow-signed-files.csv).Hash
    ```

3.  Open **Audit log**, and search for the result. Capitals, spaces and colons don’t matter, but it has to be complete. PowerShell cuts it short in a narrow window, which `.Hash` avoids.

![A spreadsheet that Brigalow made, found by its fingerprint](images/spreadsheet-made.png)

*Figure 10. A spreadsheet that Brigalow made, found by its fingerprint*

**If it finds “Made a spreadsheet”,** the file is exactly what Brigalow made. The entry says who downloaded it and when. Check that too, because an old list can be genuine and out of date. The list has only what that person searched for, so ask them, or compare the number of lines with your own.

**If it finds nothing,** the file isn’t exactly what Brigalow made. **That doesn’t show that anybody changed what it says,** so don’t accuse anybody. Opening it in Excel and saving it is enough, and spreadsheets from before version 1.101 aren’t recorded. Ask for the file as it was downloaded. If they don’t have it, download your own with the same search and compare the lines.

**If it finds “Downloaded a signed file”,** that’s the fingerprint of a script, not of a spreadsheet.

For a whole log that can be checked without Brigalow, use **Download as evidence** (*Give an assessor evidence*, below).

## 5.7 Hand over one person’s records

For a records request, a complaint, or someone who’s left. SOP 25 has the steps.

## 5.8 Prove who approved one file

For an auditor who has a file from a server and has to show who let it be signed. You need the **Auditor** role. This works after Brigalow has deleted its own copy, too.

1.  On the server, work out the file’s fingerprint in PowerShell, and check its signature:

    ``` powershell
    Get-FileHash .\Restart-Spooler.ps1
    Get-AuthenticodeSignature .\Restart-Spooler.ps1 | Format-List Status, SignerCertificate, TimeStamperCertificate
    ```

    `Valid` means nobody has changed it since it was signed.

2.  In Brigalow, open **Scripts**, then **Signed files**. Paste the fingerprint into the search box and choose **Search**. One result means that this exact file came from Brigalow.

3.  Choose its name. The page says who uploaded it, who approved it and when, and what the checks found. Beside **Approved by**, **Brigalow’s automatic checks. They found nothing risky.** means that no person approved it.

4.  Choose **See who downloaded it**. The fingerprint there is the signed copy’s, so it’s the one from step 1. The one on the file’s own page is the original’s, before the signature was added, so it’s different.

5.  Open **Audit log** and search for the file’s name. Choose **Entry** beside the approval to see it exactly as it was stored.

6.  To show that the log hasn’t been changed, get the evidence file and check it, as in the next section.

**If you start from a ticket number instead,** search **Signed files** for it. That finds every file sent with it. If there’s nothing, or something’s missing, search the **Audit log** for it as well: a build that only collected copies that were already signed is there, as **Downloaded a signed file**, with its ticket and run number. Builds that use `Send-ForSigning.ps1` from before version 1.90 don’t give the ticket when they collect. For those, look at the run in the build system.

**If the search finds nothing,** the file was changed after it was signed, or something else signed it. It could also have been signed before Brigalow’s database was restored from a backup. Your SIEM still has that:

```kusto
let id = toscalar(Brigalow_CL
  | where Action == "script.downloaded" and tostring(Details.signed_sha256) == tolower("<fingerprint>")
  | project Subject | take 1);
Brigalow_CL | where Subject == id | project TimeGenerated, ActorName, Action, Details | order by TimeGenerated asc
```

If that finds nothing either, look at who the certificate belongs to. If it’s yours, tell your security team straight away (SOP 9).

Keep a picture of the file’s page, the evidence file and the last entry’s `EntryHash` from your SIEM together.

## 5.9 Give an assessor evidence

![Giving an assessor evidence](images/guide-audit.png)

*Figure 11. Giving an assessor evidence*

1.  Choose **Download as evidence**. This is the whole log, exactly as stored.
2.  Clear the search, then choose **Download for Excel** for a copy that’s easy to read. With a search, it has only what the search found.
3.  Ask your security team for the last entry in the SIEM: its number and its `EntryHash`.
4.  Send all three to the assessor, with the `brig` tool. Whoever runs your server can give you that. It’s inside the Brigalow image.

The assessor checks the evidence file with the `brig` tool:

``` bash
brig audit verify brigalow-audit.jsonl
```

It says how many entries it checked and when the file was made, then prints the last entry’s number and hash. **Check that the time is when you downloaded it.** Every download ends with an entry about itself, so the tool warns you if that’s missing. The entry with that number in the SIEM should have the same hash. If the SIEM has later entries from before the file was downloaded, some are missing from the end of the file.

## 5.10 What that check proves, and what it doesn’t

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
