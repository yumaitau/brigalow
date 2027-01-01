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
5.  **If they were in a team,** do SOP 33 as well. Blocking them is the same, but the team may now have nobody who can approve.
6.  If their page says that they look after signed files, hand those to somebody else (SOP 29). It can wait a day. Until then, only administrators and the people who downloaded a file hear if it’s stopped.

**Check it worked.** Their page says they’re blocked. They’re signed out at once, and API tokens they made have stopped working.

![A blocked person’s page](images/user-blocked.png)

*Figure 1. A blocked person’s page*

**If they were an administrator, or looked after the server,** blocking them isn’t enough. Do SOP 26 as well, the same day.

**How long each way in stays open, at most:**

| Way in | If you block them in Brigalow | If you only take them out of the group in Entra ID |
|----|----|----|
| A browser they’re signed in with | Closed at once | 15 minutes without use, if your site locks sessions. Otherwise one hour. Approving, and giving anyone access on the **Users** page, stop after 5 minutes, or as soon as Microsoft notices if that takes longer. **An administrator can go on making policies and API tokens with commands for the whole hour** |
| An approval they’ve given on a file that needs two | Stops counting at once | 12 hours after they last signed in |
| An API token they made as an administrator | Closed at once | **30 days from when it was made,** unless they sign in again. Brigalow only hears about a group when somebody signs in |
| A build that needs no token | Stays open. It belongs to the repository, not to a person | Stays open. SOP 27 cuts it off |
| A signed file they already have | Goes on working. SOP 4 stops one | The same |

That’s why blocking comes first. To prove that it’s closed, look at their page: it says **Blocked**, and doesn’t mention API tokens. Tokens of somebody who only lost the role are still listed on **Users**, as not working now. Turn those off too, so that they can’t come back with the role.

**If their account was compromised,** also:

1.  Open **Audit log**, search for their name, choose **Filter**, and set **From** to the last time you’re sure it was really them. Then choose **Show**.
2.  On their page, choose **See their signed files**. It lists every signed file they uploaded or approved, and says which. Treat each approval as suspect and follow SOP 4. To see files that weren’t signed, search for their name in **Scripts**.

**Record.** The ticket or incident number, and the list of files if you made one.
