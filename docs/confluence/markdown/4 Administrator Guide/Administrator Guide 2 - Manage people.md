# Administrator Guide 2 - Manage people

![Giving someone access](images/guide-people.png)

*Figure 1. Giving someone access*

![The Users page](images/users.png)

*Figure 2. The Users page*

## 2.1 Let someone new in

1.  Send them Brigalow’s address and ask them to sign in once. They’ll see a page saying they don’t have access yet.
2.  Open **Users**. They’re under **Waiting for access**.
3.  Choose their name.
4.  Tick the roles they need.
5.  If they’re a submitter, untick any type of file they shouldn’t upload. All are ticked to start with, including Office files and programs if you’ve turned those on.
6.  Choose **Save access**, then ask them to sign in again.

If you use groups, add them to the right group before they first sign in and they won’t need any of this.

## 2.2 Change someone’s roles

![One person’s access. Roles from groups have a padlock, and roles given here have a tick box](images/user.png)

*Figure 3. One person’s access. Roles from groups have a padlock, and roles given here have a tick box*

1.  Open **Users** and choose their name.
2.  Look at which kind of role it is:
    - **A tick box** means it was given in Brigalow. Tick or untick it, then choose **Save access**.
    - **A padlock** means it comes from a group. Choose the link to the group, choose **Members**, and add or remove them there. Then come back and choose **Only sign them out**.
3.  They’re signed out, and the change applies when they sign in again.

> **Note:** After taking away a group role, check their page once they’ve signed in again. If the role now has a tick box, it was given in Brigalow too. Untick it and save.

## 2.3 Block someone

![A blocked person](images/user-blocked.png)

*Figure 4. A blocked person*

1.  Open their page.
2.  Under **Remove or pause access**, choose the red **Block** button.

They’re signed out straight away and can’t get back in, even if a group still gives them a role. API tokens they made stop working. What they did stays in the audit log.

To let them back in, choose **Unblock**. Tokens they made before stay off, so they’ll need new ones.

## 2.4 When someone’s name or address changes

Brigalow knows people by their permanent ID in your sign-in service. So when somebody marries, or gets a new address, nothing they’ve done is lost, and neither are their roles. Nobody has to do anything.

|  |  |
|----|----|
| What people see | The new name everywhere, from their next sign-in. That includes files they approved years ago |
| Where the old name is | In the **Audit log**, as **Signed in with a new name or address**, with what it was before |
| Finding what they did | Search the audit log for either name. **Signed files**, **Scripts** and **Users** know only the new one |
| Settings | None. It’s always on. Changes from before version 1.94 aren’t recorded |

**If a leaver’s address is given to somebody new,** the new person gets none of the leaver’s roles, files or approvals, because their ID is different. Brigalow doesn’t send the leaver’s emails any more either, or the new person would read about files that aren’t theirs. If that was a mistake, and the first person signs in again within a week, they get the ones that still matter. If the leaver still has a role, **Users** says so. Block them (SOP 3):

![Users, when something about the roles needs attention](images/users-check.png)

*Figure 5. Users, when something about the roles needs attention*

**If somebody comes back,** look at their page in **Users**:

- **Your sign-in service still had their old account.** They’re the same person here. If you blocked them, choose **Unblock**. Then check their roles, because any that were given in Brigalow are still there.
- **They have a new account.** They’re a new person here, with only the roles their groups give them, and they can’t see what they uploaded before. An auditor or administrator still can. Their old account stays on the list, so block it.

## 2.5 Why you can’t change your own page

![An administrator’s own page](images/user-yourself.png)

*Figure 6. An administrator’s own page*

This stops an administrator giving themselves more power, or locking themselves out by mistake. Ask another administrator.
