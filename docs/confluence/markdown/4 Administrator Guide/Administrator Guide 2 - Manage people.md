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

**If they look after signed files, their page says how many.** Hand those to somebody else, as below.

## 2.4 Hand over somebody’s files

Every signed file has an owner, who hears when it’s stopped, turns up on a threat list or needs a reviewer. At first that’s whoever sent it. When people leave or change jobs, give their files to somebody else. Nobody has to send anything again. You need the **Administrator** role.

![Somebody who has left still looks after files](images/user-owns.png)

*Figure 5. Somebody who has left still looks after files*

| To hand over | Do this |
|----|----|
| Everything one person has | Open their page on **Users**. Near the bottom, choose the **New owner**, then **Hand over** |
| Only some files | Open **Signed files**, choose **Hand files over**, and tick them. Choose the **New owner** under the list, then **Hand over**. It works for one page of the list at a time |
| One file | Open its page. Under **Who looks after it**, choose **Hand it to somebody else** |

![Choosing files to hand over](images/signed-hand-over.png)

*Figure 6. Choosing files to hand over*

- **The new owner has to be able to open the files already.** That’s an approver, a project administrator or an administrator. Somebody who only uploads can open nothing but their own uploads, so they can only be given those. An auditor can’t be an owner, because they change nothing in Brigalow. If the right person only uploads, have them send the files once themselves (SOP 28).
- **They get one email,** however many files there are. You don’t get one if you give files to yourself.
- **Who uploaded a file and who approved it never changes.** The audit log has an entry for each file, with the old and the new owner.
- **Owning a file doesn’t stop anybody from approving its next version.** The rule is that nobody approves what they uploaded themselves. An owner who didn’t write the new version reads it as independently as anyone, and knows best what it should do. If they did upload it, somebody else has to approve it, as always.
- **An owner can stop a file,** just as whoever uploaded it can. Stopping only ever takes something away. If somebody else looks after a copy of the same file, only an administrator can stop it.
- **If it’s interrupted,** such as by a restart, the files that were already handed over stay that way, and the new owner gets an email about those. Do it again for the rest. They get another email then.

**A file from a build or an API token has no owner,** because there’s no person who sent it. Brigalow says **No owner** instead of guessing, such as by naming whoever made the token. Choose somebody if the file matters.

**To find files that nobody can answer for,** open **Signed files**, choose **Filter** and type `none` under **Owner**. That’s every file with no owner, and every file whose owner is blocked or can’t open it any more. You can also type part of a name or email address, or `me`.

## 2.5 When someone’s name or address changes

Brigalow knows people by their permanent ID in your sign-in service. So when somebody marries, or gets a new address, nothing they’ve done is lost, and neither are their roles. Nobody has to do anything.

|  |  |
|----|----|
| What people see | The new name everywhere, from their next sign-in. That includes files they approved years ago |
| Where the old name is | In the **Audit log**, as **Signed in with a new name or address**, with what it was before |
| Finding what they did | Search the audit log for either name. **Signed files**, **Scripts** and **Users** know only the new one |
| Settings | None. It’s always on. Changes from before version 1.94 aren’t recorded |

**If a leaver’s address is given to somebody new,** the new person gets none of the leaver’s roles, files or approvals, because their ID is different. Brigalow doesn’t send the leaver’s emails any more either, or the new person would read about files that aren’t theirs. If that was a mistake, and the first person signs in again within a week, they get the ones that still matter. If the leaver still has a role, **Users** says so. Block them (SOP 3):

![Users, when something about the roles needs attention](images/users-check.png)

*Figure 7. Users, when something about the roles needs attention*

**If somebody comes back,** look at their page in **Users**:

- **Your sign-in service still had their old account.** They’re the same person here. If you blocked them, choose **Unblock**. Then check their roles, because any that were given in Brigalow are still there.
- **They have a new account.** They’re a new person here, with only the roles their groups give them, and they can’t see what they uploaded before. An auditor or administrator still can. Their old account stays on the list, so block it.

## 2.6 Why you can’t change your own page

![An administrator’s own page](images/user-yourself.png)

*Figure 8. An administrator’s own page*

This stops an administrator giving themselves more power, or locking themselves out by mistake. Ask another administrator.
