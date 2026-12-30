# SOP 5 - Review who has access

| Procedure |                                      |
|-----------|--------------------------------------|
| Purpose   | Find access people no longer need    |
| Who       | Administrator, with the system owner |
| When      | Every three months                   |
| Time      | 30 minutes                           |

1.  Open **Users** and choose **Download for Excel**. It lists everyone who has ever signed in, with their roles and where each came from, the types of file they can upload, how many working API tokens they’ve made, when they last signed in, and who last changed their access.

    ![Everyone with a role, and where it came from](images/users.png)

    *Figure 1. Everyone with a role, and where it came from*

2.  In Entra ID, open the key custodians’ group and list its members. Custodians don’t all appear on the **Users** page until they sign in.

3.  With the system owner, go through the list and ask:

    - Do they still work here, in the same job?
    - Have they used it in the last three months? Sort the list by **Days since then**.
    - Does each submitter still need every type of file they can upload? Look hardest at programs and installers.
    - Does **Users** say **Check who has these roles**? It shows if anyone is both an administrator and a key custodian, or if there’s only one administrator or approver. It also shows if somebody else signs in with a leaver’s address now. Put those right.

4.  Change or block people with SOPs 2 and 3.

5.  **See who approves whom.** Open **Scripts**, choose **Signed files**, clear the search and choose **Download for Excel**. In PowerShell, in the folder with that spreadsheet:

    ``` powershell
    $signed = Import-Csv .\brigalow-signed-files.csv | Where-Object 'Approved by' -notlike 'Automatic checks only*'
    $signed | Group-Object 'Uploaded by', 'Approved by' | Sort-Object Count -Descending | Format-Table Count, Name -AutoSize
    $signed | Where-Object { ([datetime] $_.'Signed (UTC)') - ([datetime] $_.'Uploaded (UTC)') -lt '00:05' } |
      Format-List File, 'Uploaded by', 'Approved by', Link
    ```

    The first list counts each pair of author and approver. Two people who nearly always approve each other’s files may be fine in a small team, but ask. The second shows files that were signed within five minutes of being uploaded, checks included. Open a few of the long ones: could anybody have read them in that time? **Brigalow can’t tell whether a reviewer really read something,** or that two accounts belong to one person. If that worries you, make a review policy that needs two approvals (SOP 7).

6.  **See whether a rule was loosened for a while.** Open **Audit log**, choose **Keys and settings**, and set **From** to the last review. Ask about every new policy, and every **Started with different rules** you can’t match with a change. Somebody who loosens a rule and puts it back leaves two of those. If you find that, look in **Signed files** at what was signed in between.

7.  Look for API tokens nobody needs. **Users** lists the ones that still work under **API tokens**, with who made each one, when it was last used and when it stops working. **See what it did** shows the files it sent, which usually tells you what uses it. If **Last used** says **Not since the last update**, Brigalow doesn’t know about earlier use, so always look there first. To turn one off, see the *Administrator Guide*, guide 12.

8.  If pipelines use Brigalow, check that each one’s branch is still protected, and that nobody can bypass that (*Administrator Guide*, guide 12). Brigalow can’t see it.

**Check it worked.** The list matches what the system owner agreed to.

**Record.** The spreadsheet with its date, who reviewed it, and what changed. The audit log shows who downloaded it and when.
