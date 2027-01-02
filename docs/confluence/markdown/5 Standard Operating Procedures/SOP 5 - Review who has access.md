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
    - **If you keep teams apart,** is everybody who sees every project’s files meant to? **Whose files they can see** says **Every project** for them, and **Users** lists them above the people. That’s only who has signed in. **Users** also names the groups that give such a role, so go through the members of each one in your sign-in service.
    - Does **Users** say **Check who has these roles**? It shows if anyone is both an administrator and a key custodian, or if there’s only one administrator or approver. It also shows if somebody else signs in with a leaver’s address now. Put those right.

4.  Change or block people with SOPs 2 and 3.

5.  **See who approves whom.** Open **Scripts**, **Signed files**, then **Who approves whom**. It shows how often each reviewer approved each author in the last 90 days, how often it went the other way, and how many were approved within a minute of being ready.

    ![Who approves whom](images/who-approves.png)

    *Figure 2. Who approves whom*

    Two people who nearly always approve each other’s files may be fine in a small team, but ask. Then open a few of their longer files. Could anybody have read them in that time? **Brigalow can’t tell whether a reviewer really read something,** or that two accounts belong to one person. If that worries you, make a review policy that needs two approvals (SOP 7).

    For another period, or to count something else, use **Download for Excel** on **Signed files**.

6.  **See whether a rule was loosened for a while.** Open **Audit log**, choose **Keys and settings**, then **Filter**, set **From** to the last review, and choose **Show**. Ask about every new policy, and every **Started with different rules** you can’t match with a change. Somebody who loosens a rule and puts it back leaves two of those. If you find that, look in **Signed files** at what was signed in between.

    **Then look for approvers who only had the role for a moment.** In the spreadsheet from **Signed files**, filter the column **Approvers who got or lost the role within a week** for anything that isn’t empty. Ask about each one you can’t match with somebody starting, leaving or covering. It doesn’t show roles from a group, so check who joined the approvers’ group in Entra ID’s audit log too.

7.  Look for API tokens nobody needs. **Users** lists the ones that still work under **API tokens**, with who made each one, when it was last used and when it stops working. **See what it did** shows the files it sent, which usually tells you what uses it. If **Last used** says **Not since the last update**, Brigalow doesn’t know about earlier use, so always look there first. To turn one off, see the *Administrator Guide*, guide 12.

8.  If pipelines use Brigalow, check that each one’s branch is still protected, and that nobody can bypass that (*Administrator Guide*, guide 12). GitHub and GitLab only tell Brigalow that there’s some protection, and Azure DevOps doesn’t even say that.

**Check it worked.** The list matches what the system owner agreed to.

**Record.** The spreadsheet with its date, who reviewed it, and what changed. The audit log shows who downloaded it and when.
