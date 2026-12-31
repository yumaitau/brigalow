# SOP 3 - Block someone who has left

| Procedure |  |
|----|----|
| Purpose | Stop someone using Brigalow straight away |
| Who | Administrator |
| When | On the day someone leaves, or as soon as an account may be compromised |
| Time | 2 minutes |

1.  **Start here, not in Entra ID.** Only blocking them in Brigalow stops their approvals straight away. Open **Users** and choose their name. If it says that API tokens they made still work, blocking stops those too, and anything that uses them. Unless the account may be compromised, replace the ones that are needed first, as in step 6 of SOP 2.
2.  Under **Remove or pause access**, choose the red **Block** button with their name on it.
3.  Remove them from the Brigalow groups in Entra ID. **That isn’t enough by itself.** Brigalow only hears about it when they sign in. Until then they stay on the list of approvers, and an approval they’ve given counts for up to 12 hours after they last signed in.
4.  Open **Approvals**. If anything was waiting only for them, ask another approver to look, or ask the author to upload it again. If your files need two approvals, one they’ve already given stops counting, and someone else has to give it.

**Check it worked.** Their page says they’re blocked. They’re signed out at once, and API tokens they made have stopped working.

![A blocked person’s page](images/user-blocked.png)

*Figure 1. A blocked person’s page*

**If they were an administrator, or looked after the server,** blocking them isn’t enough. Do SOP 26 as well, the same day.

**If their account was compromised,** also:

1.  Open **Audit log**, search for their name, choose **Filter**, and set **From** to the last time you’re sure it was really them. Then choose **Show**.
2.  On their page, choose **See their signed files**. It lists every signed file they uploaded or approved, and says which. Treat each approval as suspect and follow SOP 4. To see files that weren’t signed, search for their name in **Scripts**.

**Record.** The ticket or incident number, and the list of files if you made one.
