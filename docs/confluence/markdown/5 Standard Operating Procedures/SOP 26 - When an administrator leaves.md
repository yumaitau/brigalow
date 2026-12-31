# SOP 26 - When an administrator leaves

| Procedure |  |
|----|----|
| Purpose | Make sure that someone who could change everything can’t get back in |
| Who | Another administrator, with whoever looks after Azure and Entra ID |
| When | The same day. Before they’re told, if they’re leaving on bad terms |
| Time | 1 hour |

An administrator can leave a way back without breaking a rule: a role for a second account, or a build that still sends files. Brigalow records what’s done inside it. It can’t see Azure, Entra ID or your repositories, so check those too.

**Before you start.** Make sure that another person is an administrator, and that they’ve signed in this week.

**In Brigalow**

1.  Block them, as in SOP 3. Their sessions and the API tokens they made stop straight away.
2.  Open **Audit log**, choose **Sign-ins and access**, and search for their name. Choose **Filter**, set **From** to at least three months ago, and choose **Show**. Look at every **Changed access** entry, and ask of each person:
    - Do they really work here, and did somebody ask for that role?
    - Is it a second account of the person who’s leaving?

    Take the role away if you can’t tell (SOP 2). **Block an account that nobody can explain.** Any administrator can unblock the person again, so do this straight after step 1.
3.  Choose **Keys and settings** in the same log, and search for their name again. Look for policies, how long files are kept, and release windows you didn’t expect.
4.  Open **Users**. Turn off API tokens nobody can explain, whoever made them. Under **Builds that need no token**, check that each build is still wanted.
5.  On their page, choose **See their signed files**. If they left on bad terms, look at what they approved in the last weeks, and stop anything that’s wrong (SOP 4).

**Outside Brigalow**

6.  In Entra ID, take them out of the four Brigalow groups. Then check who **owns** those groups and the **Brigalow** app registration, because an owner can add people. Check that the app registration has no client secrets or certificates: Brigalow doesn’t use any.
7.  In Azure, remove their roles on both resource groups and on the subscription. **Owner** and **Contributor** can change what the site runs.
8.  Find the private folder (`app-command`, `state.json`, `entra.json` and the rest), and change who can open it. They may have a copy. It has no passwords in it, and it’s no use without a role in Azure.
9.  Check `app-command` and `pipelines.json` for networks and builds that nobody can explain, then run `app-command` once. If the rules that run are different from the last time, the audit log says **Started with different rules**, and which ones.
10. For each trusted build, check who can change its branch, and remove the person who’s leaving (*Administrator Guide*, guide 12).
11. If they could read the vault or run set-up jobs, replace the passwords (SOP 18). They could never copy the signing key.

**Check it worked.** Nobody but the people on your list has a role in **Users**. Nothing in the audit log is from their account after the time you blocked it, except refused attempts.

**In the next week,** look at **Sign-ins and access** each day. An attempt from a blocked account is recorded.

**Record.** The ticket, the date and time, each account you changed, and who checked Azure and Entra ID.
